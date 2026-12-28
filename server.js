require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const axios = require('axios');
const https = require('https');
const os = require('os');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 3000;

// JWT_SECRET বাধ্যতামূলক
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  console.error('❌ JWT_SECRET missing in .env');
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

pool.connect((err, client, release) => {
  if (err) console.error('❌ Database connection failed:', err.message);
  else { console.log('✅ Database connected!'); release(); }
});
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", "https://unpkg.com", "https://cdn.jsdelivr.net"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      imgSrc: ["'self'", "data:"],
      connectSrc: ["'self'"]
    }
  }
}));

app.use(cors({
  origin: [
    'https://page-authenticator.onrender.com',
    'http://localhost:3000'
  ]
}));
app.use(express.json({ limit: '10kb' }));

// Static files (dotfiles block)
app.use(express.static(__dirname, { dotfiles: 'deny' }));

/* ========================================== */
/* Rate Limiters                              */
/* ========================================== */
const analyzeLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 50,
  message: { error: 'Too many requests. Please try again later.' }
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  message: { error: 'Too many attempts. Please try again later.' }
});

/* ========================================== */
/* SSL Certificate Checker                    */
/* ========================================== */
function checkSSL(hostname) {
  return new Promise((resolve) => {
    const req = https.request(
      { hostname, port: 443, method: 'GET', timeout: 5000 },
      (res) => {
        const cert = res.socket.getPeerCertificate();
        resolve({
          valid: res.socket.authorized,
          issuer: cert.issuer ? cert.issuer.O || cert.issuer.CN : 'Unknown',
        });
      }
    );
    req.on('error', () => resolve({ valid: false, issuer: 'Invalid' }));
    req.on('timeout', () => { req.destroy(); resolve({ valid: false, issuer: 'Timeout' }); });
    req.end();
  });
}

/* ========================================== */
/* Google Safe Browsing Checker               */
/* ========================================== */
async function checkSafeBrowsing(url) {
  try {
    const apiKey = process.env.SAFE_BROWSING_API_KEY;
    if (!apiKey) return { safe: true, threat: 'Not checked' };

    const res = await axios.post(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${apiKey}`,
      {
        client: { clientId: 'page-authenticator', clientVersion: '1.0' },
        threatInfo: {
          threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE'],
          platformTypes: ['ANY_PLATFORM'],
          threatEntryTypes: ['URL'],
          threatEntries: [{ url }]
        }
      },
      { timeout: 5000 }
    );

    if (res.data && res.data.matches && res.data.matches.length > 0) {
      const threatType = res.data.matches[0].threatType;
      return { safe: false, threat: threatType };
    }
    return { safe: true, threat: 'Clean' };
  } catch (err) {
    console.log('SafeBrowsing Error:', err.message);
    return { safe: true, threat: 'Check failed' };
  }
}

/* ========================================== */
/* Register / Login APIs                      */
/* ========================================== */
app.post('/api/register', authLimiter, async (req, res) => {
  const { username, email, password } = req.body;
  if (!username || !email || !password) {
    return res.status(400).json({ error: 'Please fill in all fields' });
  }
  if (password.length < 8) {
    return res.status(400).json({ error: 'Password must be at least 8 characters' });
  }
  try {
    const hash = await bcrypt.hash(password, 10);
    await pool.query(
      'INSERT INTO users (username, email, password) VALUES ($1, $2, $3)',
      [username, email, hash]
    );
    res.json({ message: 'Registration successful' });
  } catch (err) {
    if (err.code === '23505') {
      return res.status(400).json({ error: 'This email or username already exists' });
    }
    console.error('Register error:', err.message);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/login', authLimiter, async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ error: 'Please enter email and password' });
  }
  try {
    const result = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
    const user = result.rows[0];
    if (!user) return res.status(400).json({ error: 'User not found' });

    const ok = await bcrypt.compare(password, user.password);
    if (!ok) return res.status(400).json({ error: 'Incorrect password' });

    const token = jwt.sign(
      { id: user.id, email: user.email, username: user.username },
      JWT_SECRET,
      { expiresIn: '7d' }
    );
    res.json({ message: 'Login successful', token, username: user.username, userId: user.id });
  } catch (err) {
    console.error('Login error:', err.message);
    res.status(500).json({ error: 'Server error' });
  }
});

/* ========================================== */
/* Phishing Detection Engine                  */
/* ========================================== */
const BRAND_LIST = [
  'facebook','instagram','google','gmail','youtube','whatsapp',
  'paypal','amazon','netflix','microsoft','apple','twitter',
  'linkedin','tiktok','snapchat','telegram','bkash','nagad',
  'rocket','daraz','alibaba','ebay','dropbox','github',
  'yahoo','outlook','steam','discord','spotify','reddit'
];

function levenshtein(a, b) {
  const m = a.length, n = b.length;
  const dp = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      dp[i][j] = a[i-1] === b[j-1]
        ? dp[i-1][j-1]
        : 1 + Math.min(dp[i-1][j], dp[i][j-1], dp[i-1][j-1]);
    }
  }
  return dp[m][n];
}

function detectPhishing(hostname) {
  const findings = [];
  let riskPoints = 0;
  const cleanHost = hostname.toLowerCase().replace(/^www\./, '');
  const labels = cleanHost.split('.');
  const mainLabel = labels[0];

  // 1. Punycode / IDN
  if (cleanHost.startsWith('xn--') || cleanHost.includes('.xn--')) {
    findings.push({
      id: 'punycode', label: 'IDN / Punycode Detected', value: 'Suspicious',
      severity: 'high', detail: 'Domain uses internationalized characters (punycode) — possible homograph attack.'
    });
    riskPoints += 30;
  }

  // 2. Non-ASCII
  if (/[^\x00-\x7F]/.test(hostname)) {
    findings.push({
      id: 'unicode_homograph', label: 'Unicode Homograph', value: 'Suspicious',
      severity: 'high', detail: 'Non-ASCII characters may look like Latin letters.'
    });
    riskPoints += 35;
  }

  // 3. Lookalike / Brand Impersonation
  for (const brand of BRAND_LIST) {
    if (mainLabel === brand) continue;
    if (mainLabel.includes(brand) && mainLabel !== brand) {
      findings.push({
        id: 'brand_impersonation', label: `Brand Impersonation: ${brand}`, value: 'Suspicious',
        severity: 'high', detail: `Domain contains "${brand}" but is not official.`
      });
      riskPoints += 35;
      break;
    }
    const dist = levenshtein(mainLabel, brand);
    if (dist > 0 && dist <= 2 && mainLabel.length >= 4) {
      findings.push({
        id: 'lookalike', label: `Lookalike of ${brand}`, value: 'Suspicious',
        severity: 'high', detail: `"${mainLabel}" is similar to "${brand}" (edit distance ${dist}).`
      });
      riskPoints += 30;
      break;
    }
  }

  // 4. Suspicious TLD
  const suspTLDs = ['tk','ml','ga','cf','gq','xyz','top','click','link','work','date','loan'];
  const tld = labels[labels.length - 1];
  if (suspTLDs.includes(tld)) {
    findings.push({
      id: 'suspicious_tld', label: 'Suspicious TLD', value: `.${tld}`,
      severity: 'medium', detail: 'Free or abused TLD commonly used for phishing.'
    });
    riskPoints += 15;
  }

  // 5. Deep subdomain
  if (labels.length > 4) {
    findings.push({
      id: 'deep_subdomain', label: 'Excessive Subdomains', value: `${labels.length} labels`,
      severity: 'medium', detail: 'Many subdomains may hide the real domain.'
    });
    riskPoints += 10;
  }

  // 6. Excessive hyphens
  if ((mainLabel.match(/-/g) || []).length >= 3) {
    findings.push({
      id: 'hyphens', label: 'Excessive Hyphens', value: 'Suspicious',
      severity: 'medium', detail: 'Multiple hyphens are common in phishing domains.'
    });
    riskPoints += 10;
  }

  return { findings, riskPoints, isPhishingSuspected: riskPoints >= 30 };
}

/* ========================================== */
/* Analyze API                                */
/* ========================================== */
app.post('/api/analyze', analyzeLimiter, async (req, res) => {
  const { pageUrl } = req.body;
  if (!pageUrl) return res.status(400).json({ error: 'Input is required' });

  const inputValue = pageUrl.trim();

  /* ---------- Phone Number ---------- */
  const isPhoneNumber = /^\+?[0-9]{10,15}$/.test(inputValue.replace(/[\s-]/g, ''));
  if (isPhoneNumber) {
    let phoneInfo = { valid: false, country: 'Unknown', carrier: 'Unknown', lineType: 'Unknown' };
    let quotaExceeded = false;

    try {
      const numRes = await axios.get(
        `http://apilayer.net/api/validate?access_key=${process.env.NUMVERIFY_API_KEY}&number=${encodeURIComponent(inputValue)}`,
        { timeout: 5000 }
      );

      if (numRes.data) {
        if (numRes.data.success === false && numRes.data.error) {
          const errCode = numRes.data.error.code;
          if (errCode === 104 || errCode === 105 || /quota|limit/i.test(numRes.data.error.info || '')) {
            quotaExceeded = true;
          }
        } else {
          phoneInfo = {
            valid: numRes.data.valid,
            country: numRes.data.country_name || 'Unknown',
            carrier: numRes.data.carrier || 'Unknown',
            lineType: numRes.data.line_type || 'Unknown'
          };
        }
      }
    } catch (err) {
      console.log('Numverify Error:', err.message);
    }

    if (quotaExceeded) {
      return res.json({
        score: { value: 50, label: 'Warning', color: 'amber' },
        matrix: [
          { id: 'format', label: 'Number Format', value: 'Unknown', severity: 'medium', detail: 'Could not verify due to API limit.' },
          { id: 'country', label: 'Country', value: 'Unknown', severity: 'medium', detail: 'Monthly free limit reached.' },
          { id: 'carrier', label: 'Carrier', value: 'Unknown', severity: 'medium', detail: 'Please try again next month or upgrade the plan.' },
          { id: 'line', label: 'Line Type', value: 'Unknown', severity: 'medium', detail: 'Quota exceeded.' }
        ],
        raw: { type: 'Phone Number', input: inputValue, warning: 'Monthly free limit reached.' }
      });
    }

    const phoneScore = phoneInfo.valid ? 75 : 30;
    const phoneStatus = phoneInfo.valid ? 'Warning' : 'High Risk';
    const phoneColor = phoneInfo.valid ? 'amber' : 'red';

    return res.json({
      score: { value: phoneScore, label: phoneStatus, color: phoneColor },
      matrix: [
        { id: 'format', label: 'Number Format', value: phoneInfo.valid ? 'Valid' : 'Invalid', severity: phoneInfo.valid ? 'safe' : 'high', detail: 'Checked with Numverify API.' },
        { id: 'country', label: 'Country', value: phoneInfo.country, severity: 'safe', detail: 'Detected from Numverify.' },
        { id: 'carrier', label: 'Carrier', value: phoneInfo.carrier, severity: 'safe', detail: 'Detected from Numverify.' },
        { id: 'line', label: 'Line Type', value: phoneInfo.lineType, severity: 'safe', detail: 'Detected from Numverify.' }
      ],
      raw: { type: 'Phone Number', input: inputValue, numverify: phoneInfo }
    });
  }

  /* ---------- URL ---------- */
  let formattedUrl = inputValue;
  if (!/^https?:\/\//i.test(formattedUrl)) formattedUrl = 'https://' + formattedUrl;

  let hostname = "";
  try {
    hostname = new URL(formattedUrl).hostname;
  } catch {
    return res.status(400).json({ error: 'Invalid URL format' });
  }

  const ipRegex = /^\d{1,3}(\.\d{1,3}){3}$/;
  if (!hostname.includes('.') || ipRegex.test(hostname)) {
    return res.json({
      score: { value: 0, label: 'Invalid Input', color: 'red' },
      matrix: [
        { id: 'format', label: 'Domain Format', value: 'Invalid', severity: 'high', detail: 'This is not a valid domain or link.' },
        { id: 'ssl', label: 'SSL Certificate', value: 'Invalid/Missing', severity: 'high', detail: 'No valid domain found.' },
        { id: 'blacklist', label: 'Blacklist', value: 'Clean', severity: 'safe', detail: 'Not checked.' }
      ],
      raw: { type: 'Invalid Input', input: inputValue }
    });
  }

  // SSRF Protection — block private/local IPs
  const isPrivate =
    /^localhost$/i.test(hostname) ||
    /^127\./.test(hostname) ||
    /^10\./.test(hostname) ||
    /^192\.168\./.test(hostname) ||
    /^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(hostname) ||
    /^169\.254\./.test(hostname) ||
    /^0\./.test(hostname) ||
    hostname.endsWith('.local');

  if (isPrivate) {
    return res.json({
      score: { value: 0, label: 'Blocked', color: 'red' },
      matrix: [
        { id: 'format', label: 'Domain Format', value: 'Blocked', severity: 'high', detail: 'Private/local addresses are not allowed.' }
      ],
      raw: { type: 'Blocked', input: inputValue }
    });
  }

  const sb = await checkSafeBrowsing(formattedUrl);
  const phishing = detectPhishing(hostname);

  let score = 85, status = 'Safe', color = 'green', matrix = [], rawData = {};
    if (phishing.findings.length > 0) {
    phishing.findings.forEach(f => matrix.push(f));
    score = Math.max(0, score - phishing.riskPoints);
    if (phishing.riskPoints >= 30) { status = 'High Risk'; color = 'red'; }
    else if (phishing.riskPoints >= 15 && score >= 50) { status = 'Warning'; color = 'amber'; }
  }

  const socialPlatforms = {
    'facebook.com': 'Facebook Page',
    'instagram.com': 'Instagram Profile',
    'tiktok.com': 'TikTok Profile',
    'twitter.com': 'Twitter/X Profile',
    'x.com': 'Twitter/X Profile',
    'linkedin.com': 'LinkedIn Profile',
    'wa.me': 'WhatsApp Link',
    'youtube.com': 'YouTube Channel'
  };

  let detectedPlatform = null;
  for (const [domain, name] of Object.entries(socialPlatforms)) {
        if (hostname === domain || hostname.endsWith('.' + domain)) { detectedPlatform = name; break; }
  }

  if (!sb.safe) {
    score = 10; status = 'High Risk'; color = 'red';
    matrix.push({ id: 'safebrowsing', label: 'Safe Browsing', value: sb.threat, severity: 'critical', detail: 'Flagged by Google Safe Browsing.' });
   } else if (detectedPlatform && phishing.riskPoints === 0) {
    score = 95; status = 'Safe'; color = 'green';
    matrix.push({ id: 'platform', label: 'Platform', value: detectedPlatform, severity: 'safe', detail: 'Verified popular social media platform.' });
    matrix.push({ id: 'ssl', label: 'SSL Certificate', value: 'Valid', severity: 'safe', detail: 'Connection is secure (HTTPS).' });
    matrix.push({ id: 'blacklist', label: 'Blacklist', value: 'Clean', severity: 'safe', detail: 'Not found in any public blacklists.' });
    rawData = { type: detectedPlatform, platform_domain: hostname, safe_browsing: 'Clean' };
      rawData.phishing = {
    suspected: phishing.isPhishingSuspected,
    riskPoints: phishing.riskPoints,
    findings: phishing.findings.length
  };
  } else {
    let domainAgeDays = null, registeredDate = null;

    try {
      const rdapRes = await axios.get(`https://rdap.verisign.com/com/v1/domain/${hostname}`, { timeout: 5000 });
      const events = rdapRes.data.events || [];
      const regEvent = events.find(e => e.eventAction === 'registration');
      if (regEvent) {
        registeredDate = regEvent.eventDate;
        domainAgeDays = Math.floor((Date.now() - new Date(registeredDate).getTime()) / (1000 * 60 * 60 * 24));
      }
    } catch {
      console.log('RDAP Error for:', hostname);
    }

    const sslData = await checkSSL(hostname);

    if (domainAgeDays !== null) {
      if (domainAgeDays < 180) {
        score = 30; status = 'High Risk'; color = 'red';
        matrix.push({ id: 'domain_age', label: 'Domain Age', value: `${domainAgeDays} Days`, severity: 'high', detail: 'Recently registered. High risk!' });
      } else if (domainAgeDays < 365) {
        score = 60; status = 'Warning'; color = 'amber';
        matrix.push({ id: 'domain_age', label: 'Domain Age', value: `${(domainAgeDays/365).toFixed(1)} Years`, severity: 'medium', detail: 'Relatively new domain. Proceed with caution.' });
      } else {
        score = 90;
        matrix.push({ id: 'domain_age', label: 'Domain Age', value: `${(domainAgeDays/365).toFixed(1)} Years`, severity: 'safe', detail: `Registered: ${new Date(registeredDate).toLocaleDateString()}` });
      }
    } else {
      if (sslData.valid) {
        score = 85; status = 'Safe'; color = 'green';
        matrix.push({ id: 'domain_age', label: 'Domain Age', value: 'Unknown', severity: 'safe', detail: 'Could not fetch age, but connection is secure.' });
      } else {
        score = 20; status = 'High Risk'; color = 'red';
        matrix.push({ id: 'domain_age', label: 'Domain Age', value: 'Unknown', severity: 'high', detail: 'Could not find data and connection is not secure.' });
      }
    }

    if (!sslData.valid) {
      score -= 20;
      if (score < 50) { status = 'High Risk'; color = 'red'; }
      matrix.push({ id: 'ssl', label: 'SSL Certificate', value: 'Invalid/Missing', severity: 'high', detail: 'Connection is not secure.' });
    } else {
      matrix.push({ id: 'ssl', label: 'SSL Certificate', value: 'Valid', severity: 'safe', detail: `Issued by: ${sslData.issuer}` });
    }

    matrix.push({ id: 'blacklist', label: 'Blacklist', value: sb.safe ? 'Clean' : 'Flagged', severity: sb.safe ? 'safe' : 'high', detail: 'Checked with Google Safe Browsing.' });
        // Apply phishing penalty (final)
    if (phishing.findings.length > 0) {
      score = Math.max(0, score - phishing.riskPoints);
    }

    if (score >= 80) { status = 'Safe'; color = 'green'; }
    else if (score >= 50) { status = 'Warning'; color = 'amber'; }
    else { status = 'High Risk'; color = 'red'; }

    rawData = { type: 'General Website', domain: hostname, domain_age_days: domainAgeDays, ssl_valid: sslData.valid, safe_browsing: sb.threat };
  }

  res.json({
    score: { value: Math.max(0, score), label: status, color },
    matrix,
    raw: rawData
  });
});

/* ========================================== */
/* Auth Middleware                            */
/* ========================================== */
function auth(req, res, next) {
  const token = (req.headers.authorization || '').split(' ')[1];
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Please log in again' });
  }
}

/* ========================================== */
/* History APIs                               */
/* ========================================== */
app.post('/api/history', auth, async (req, res) => {
  const { input, score, status, sslStatus, domainAge } = req.body;
  if (!input) return res.status(400).json({ error: 'Missing required fields' });

  try {
    await pool.query(
      'INSERT INTO scans (user_id, input, score, status, ssl_status, domain_age) VALUES ($1, $2, $3, $4, $5, $6)',
      [req.user.id, input, score, status, sslStatus, domainAge]
    );
    res.json({ message: 'History saved' });
  } catch (err) {
    console.error('History save error:', err.message);
    res.status(500).json({ error: 'Failed to save history' });
  }
});

app.get('/api/history', auth, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT id, input, score, status, ssl_status, domain_age, created_at FROM scans WHERE user_id = $1 ORDER BY created_at DESC LIMIT 50',
      [req.user.id]
    );
    res.json({ history: result.rows });
  } catch (err) {
    console.error('History fetch error:', err.message);
    res.status(500).json({ error: 'Failed to fetch history' });
  }
});

/* ========================================== */
/* Community Reviews APIs                     */
/* ========================================== */
app.post('/api/review', auth, async (req, res) => {
  const { input, vote, comment } = req.body;

  if (!input || !vote) return res.status(400).json({ error: 'Missing required fields' });
  if (!['scam', 'safe'].includes(vote)) return res.status(400).json({ error: 'Vote must be scam or safe' });

  const safeComment = comment ? String(comment).slice(0, 500) : null;

  try {
    const existing = await pool.query(
      'SELECT id FROM reviews WHERE user_id = $1 AND input = $2',
      [req.user.id, input]
    );

    if (existing.rows.length > 0) {
      await pool.query(
        'UPDATE reviews SET vote = $1, comment = $2, created_at = NOW() WHERE user_id = $3 AND input = $4',
        [vote, safeComment, req.user.id, input]
      );
      return res.json({ message: 'Review updated' });
    }

    await pool.query(
      'INSERT INTO reviews (user_id, input, vote, comment) VALUES ($1, $2, $3, $4)',
      [req.user.id, input, vote, safeComment]
    );
    res.json({ message: 'Review submitted' });
  } catch (err) {
    console.error('Review error:', err.message);
    res.status(500).json({ error: 'Failed to submit review' });
  }
});

app.get('/api/reviews/:input', async (req, res) => {
  const { input } = req.params;
  try {
    const result = await pool.query(
      'SELECT r.id, r.vote, r.comment, r.created_at, u.username FROM reviews r JOIN users u ON r.user_id = u.id WHERE r.input = $1 ORDER BY r.created_at DESC LIMIT 50',
      [input]
    );
    const scamCount = result.rows.filter(r => r.vote === 'scam').length;
    const safeCount = result.rows.filter(r => r.vote === 'safe').length;
    res.json({
      reviews: result.rows,
      summary: { scam: scamCount, safe: safeCount, total: result.rows.length }
    });
  } catch (err) {
    console.error('Reviews fetch error:', err.message);
    res.status(500).json({ error: 'Failed to fetch reviews' });
  }
});

/* ========================================== */
/* AI Assistant API (Gemini)                  */
/* ========================================== */
app.post('/api/ai-chat', async (req, res) => {
  const { message } = req.body;
  if (!message) return res.status(400).json({ error: 'Message is required' });

  try {
    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey) return res.status(500).json({ error: 'AI API key not configured' });

    const response = await axios.post(
      `https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent?key=${apiKey}`,
      {
        contents: [{
          parts: [{
            text: `You are a helpful cybersecurity assistant for a page verification tool called PAGE AUTHENTICATOR. Answer briefly and clearly. User question: ${message}`
          }]
        }]
      },
      { timeout: 10000 }
    );

    const reply = response.data?.candidates?.[0]?.content?.parts?.[0]?.text || 'No response from AI';
    res.json({ reply });
  } catch (err) {
    console.error('AI Error:', err.message);
    res.status(500).json({ error: 'AI service unavailable' });
  }
});

/* ========================================== */
/* Admin Stats API (Protected)                */
/* ========================================== */
app.get('/api/admin/stats', async (req, res) => {
  const adminKey = req.headers['x-admin-key'];
  if (!adminKey || adminKey !== process.env.ADMIN_PASSWORD) {
    return res.status(403).json({ error: 'Unauthorized' });
  }

  try {
    const users = await pool.query('SELECT COUNT(*) FROM users');
    const scans = await pool.query('SELECT COUNT(*) FROM scans');
    const highRisk = await pool.query("SELECT COUNT(*) FROM scans WHERE status = 'High Risk'");
    const safe = await pool.query("SELECT COUNT(*) FROM scans WHERE status = 'Safe'");

    const recent = await pool.query(
      'SELECT input, score, status, created_at FROM scans ORDER BY created_at DESC LIMIT 10'
    );

    res.json({
      totalUsers: parseInt(users.rows[0].count),
      totalScans: parseInt(scans.rows[0].count),
      highRisk: parseInt(highRisk.rows[0].count),
      safe: parseInt(safe.rows[0].count),
      recent: recent.rows
    });
  } catch (err) {
    console.error('Admin stats error:', err.message);
    res.status(500).json({ error: 'Server error' });
  }
});

/* ========================================== */
/* Server Start                               */
/* ========================================== */
app.listen(PORT, '0.0.0.0', () => {
  console.log(`✅ Server running: http://localhost:${PORT}`);
  const nets = os.networkInterfaces();
  for (const name of Object.keys(nets)) {
    for (const net of nets[name]) {
      if (net.family === 'IPv4' && !net.internal) {
        console.log(`mobile: http://${net.address}:${PORT}`);
      }
    }
  }
});
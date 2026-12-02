import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import fs from 'fs';
import crypto from 'crypto';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = 3000;

app.set('trust proxy', 1);
app.use(express.json({ limit: '16kb' }));

// Protected GBAI course modules directory (outside public static assets)
const GBAI_MODULES_DIR = path.resolve(__dirname, 'gbai-modules');
const GBAI_MODULE_FILES = {
  'M1-PromptingAI': 'M1-PromptingAI.html',
  'M2-MultimodalAI': 'M2-MultimodalAI.html',
  'M3-CodingAI': 'M3-CodingAI.html',
  'M4-DelegatingAI': 'M4-DelegatingAI.html',
  'M5-AICompanion': 'M5-AICompanion.html',
};

// Protected Teaching English Innovatively with AI folder
const TEI_DIR = path.resolve(__dirname, 'teachingenglish-ai');
const TEI_MODULE_FILES = {
  module1: 'module1.html',
  module2: 'module2.html',
  module3: 'module3.html',
  module4: 'module4.html',
  module5: 'module5.html',
};
const TEI_DEFAULT_CREDENTIAL = {
  salt: 'ff785d6a5c7293b715ae084c88e49dfa',
  hash: 'a07d3c58c55196cb3ec720a3d11d1f2f47cc21b744b6fbd0730537438a02dd63d93862e9eb68a4eb86ca2d4d371b5a48093f086514a088885ed72517e4d4905c',
};

// Server-side credential store fallback for preview before env secret is set
const ACCESS_STORE_DIR = path.resolve(__dirname, 'data');
const ACCESS_STORE_PATH = path.resolve(ACCESS_STORE_DIR, 'gbai-access.json');

// Session signing secret (reads env var with ephemeral fallback)
const TOKEN_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const TOKEN_TTL_SECONDS = 60 * 60 * 12; // 12 hours

// Simple in-memory rate limiter for unlock/setup endpoints
const attemptTracker = new Map();
const MAX_ATTEMPTS = 10;
const WINDOW_MS = 15 * 60 * 1000;

function getClientKey(req) {
  return req.ip || req.socket?.remoteAddress || 'unknown';
}

function isRateLimited(clientKey) {
  const now = Date.now();
  const entry = attemptTracker.get(clientKey);
  if (!entry) return false;
  if (now > entry.resetAt) {
    attemptTracker.delete(clientKey);
    return false;
  }
  return entry.count >= MAX_ATTEMPTS;
}

function recordFailedAttempt(clientKey) {
  const now = Date.now();
  const entry = attemptTracker.get(clientKey);
  if (!entry || now > entry.resetAt) {
    attemptTracker.set(clientKey, { count: 1, resetAt: now + WINDOW_MS });
  } else {
    entry.count += 1;
  }
}

function clearAttempts(clientKey) {
  attemptTracker.delete(clientKey);
}

function getEnvAccessCode() {
  const val = (process.env.GBAI_ACCESS_CODE || '').trim();
  return val.length > 0 ? val : null;
}

function getClaimedCredential() {
  try {
    if (!fs.existsSync(ACCESS_STORE_PATH)) return null;
    const raw = fs.readFileSync(ACCESS_STORE_PATH, 'utf8');
    const parsed = JSON.parse(raw);
    if (
      parsed &&
      typeof parsed.salt === 'string' &&
      typeof parsed.hash === 'string' &&
      parsed.salt.length > 0 &&
      parsed.hash.length > 0
    ) {
      return parsed;
    }
    return null;
  } catch {
    return null;
  }
}

function isAccessConfigured() {
  return Boolean(getEnvAccessCode() || getClaimedCredential());
}

function getConfigFingerprint() {
  const envCode = getEnvAccessCode();
  if (envCode) {
    return crypto.createHash('sha256').update(`env:${envCode}`).digest('hex').slice(0, 16);
  }
  const claimed = getClaimedCredential();
  if (claimed) {
    return crypto.createHash('sha256').update(`claimed:${claimed.hash}`).digest('hex').slice(0, 16);
  }
  return 'none';
}

function verifyAccessCode(candidate) {
  if (typeof candidate !== 'string') return false;
  const trimmed = candidate.trim();
  if (trimmed.length === 0 || trimmed.length > 128) return false;

  const envCode = getEnvAccessCode();
  if (envCode) {
    const a = crypto.createHash('sha256').update(trimmed).digest();
    const b = crypto.createHash('sha256').update(envCode).digest();
    return crypto.timingSafeEqual(a, b);
  }

  const claimed = getClaimedCredential();
  if (!claimed) return false;

  try {
    const saltBuf = Buffer.from(claimed.salt, 'hex');
    const expectedBuf = Buffer.from(claimed.hash, 'hex');
    const derivedBuf = crypto.scryptSync(trimmed, saltBuf, 64);
    if (derivedBuf.length !== expectedBuf.length) return false;
    return crypto.timingSafeEqual(derivedBuf, expectedBuf);
  } catch {
    return false;
  }
}

function signAccessToken() {
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = {
    scope: 'gbai-modules',
    cfg: getConfigFingerprint(),
    iat: nowSec,
    exp: nowSec + TOKEN_TTL_SECONDS,
    jti: crypto.randomBytes(8).toString('hex'),
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sigB64 = crypto
    .createHmac('sha256', TOKEN_SECRET)
    .update(payloadB64)
    .digest('base64url');
  return `${payloadB64}.${sigB64}`;
}

function verifyAccessToken(authHeader) {
  if (typeof authHeader !== 'string' || !authHeader.startsWith('Bearer ')) {
    return false;
  }
  const token = authHeader.slice(7).trim();
  const parts = token.split('.');
  if (parts.length !== 2) return false;

  const [payloadB64, sigB64] = parts;
  if (!payloadB64 || !sigB64) return false;

  const expectedSig = crypto
    .createHmac('sha256', TOKEN_SECRET)
    .update(payloadB64)
    .digest('base64url');

  const sigBuf = Buffer.from(sigB64);
  const expectedBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    return false;
  }

  try {
    const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    const nowSec = Math.floor(Date.now() / 1000);
    if (payload.scope !== 'gbai-modules') return false;
    if (typeof payload.exp !== 'number' || payload.exp <= nowSec) return false;
    if (payload.cfg !== getConfigFingerprint()) return false;
    return true;
  } catch {
    return false;
  }
}

function getTeiEnvCode() {
  const val = (process.env.TEI_ACCESS_CODE || '').trim();
  return val.length > 0 ? val : null;
}

function getTeiConfigFingerprint() {
  const envCode = getTeiEnvCode();
  if (envCode) {
    return crypto.createHash('sha256').update(`tei-env:${envCode}`).digest('hex').slice(0, 16);
  }
  return crypto.createHash('sha256').update(`tei-default:${TEI_DEFAULT_CREDENTIAL.hash}`).digest('hex').slice(0, 16);
}

function verifyTeiAccessCode(candidate) {
  if (typeof candidate !== 'string') return false;
  const trimmed = candidate.trim();
  if (trimmed.length === 0 || trimmed.length > 128) return false;

  const envCode = getTeiEnvCode();
  if (envCode) {
    const a = crypto.createHash('sha256').update(trimmed).digest();
    const b = crypto.createHash('sha256').update(envCode).digest();
    return crypto.timingSafeEqual(a, b);
  }

  try {
    const saltBuf = Buffer.from(TEI_DEFAULT_CREDENTIAL.salt, 'hex');
    const expectedBuf = Buffer.from(TEI_DEFAULT_CREDENTIAL.hash, 'hex');
    const derivedBuf = crypto.scryptSync(trimmed, saltBuf, 64);
    if (derivedBuf.length !== expectedBuf.length) return false;
    return crypto.timingSafeEqual(derivedBuf, expectedBuf);
  } catch {
    return false;
  }
}

function signTeiAccessToken() {
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = {
    scope: 'tei-modules',
    cfg: getTeiConfigFingerprint(),
    iat: nowSec,
    exp: nowSec + TOKEN_TTL_SECONDS,
    jti: crypto.randomBytes(8).toString('hex'),
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sigB64 = crypto
    .createHmac('sha256', TOKEN_SECRET)
    .update(payloadB64)
    .digest('base64url');
  return `${payloadB64}.${sigB64}`;
}

function verifyTeiAccessToken(authHeader) {
  if (typeof authHeader !== 'string' || !authHeader.startsWith('Bearer ')) {
    return false;
  }
  const token = authHeader.slice(7).trim();
  const parts = token.split('.');
  if (parts.length !== 2) return false;

  const [payloadB64, sigB64] = parts;
  if (!payloadB64 || !sigB64) return false;

  const expectedSig = crypto
    .createHmac('sha256', TOKEN_SECRET)
    .update(payloadB64)
    .digest('base64url');

  const sigBuf = Buffer.from(sigB64);
  const expectedBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    return false;
  }

  try {
    const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    const nowSec = Math.floor(Date.now() / 1000);
    if (payload.scope !== 'tei-modules') return false;
    if (typeof payload.exp !== 'number' || payload.exp <= nowSec) return false;
    if (payload.cfg !== getTeiConfigFingerprint()) return false;
    return true;
  } catch {
    return false;
  }
}

// Block direct static access to private modules, server files, and secret files
app.use((req, res, next) => {
  let decoded = req.path;
  try {
    decoded = decodeURIComponent(req.path);
  } catch {
    return res.status(400).send('Bad request');
  }
  const lower = decoded.toLowerCase();
  if (/^\/teachingenglish-ai\/module[1-5](?:\.html)?\/?$/.test(lower)) {
    return res.redirect('/teachingenglish-ai/');
  }
  if (
    lower.startsWith('/gbai-modules') ||
    lower.startsWith('/data') ||
    lower.startsWith('/public') ||
    lower.startsWith('/.aistudio') ||
    lower.startsWith('/.env') ||
    lower === '/server.js' ||
    lower === '/package.json' ||
    lower === '/bun.lock' ||
    lower === '/.env.example'
  ) {
    return res.status(404).send('Not found');
  }
  next();
});

// GBAI lock status
app.get('/api/gbai/status', (req, res) => {
  res.set('Cache-Control', 'no-store');
  const configured = isAccessConfigured();
  const unlocked = configured && verifyAccessToken(req.headers.authorization || '');
  res.json({ configured, unlocked });
});

// One-time setup route when no env passcode or claimed hash exists yet
app.post('/api/gbai/setup', (req, res) => {
  res.set('Cache-Control', 'no-store');
  const clientKey = getClientKey(req);
  if (isRateLimited(clientKey)) {
    return res.status(429).json({ error: 'Too many attempts. Please try again later.' });
  }

  if (isAccessConfigured()) {
    return res.status(403).json({ error: 'Access code is already configured.' });
  }

  const rawCode = req.body?.code;
  if (typeof rawCode !== 'string') {
    return res.status(400).json({ error: 'Access code is required.' });
  }
  const trimmed = rawCode.trim();
  if (trimmed.length < 4 || trimmed.length > 64) {
    return res.status(400).json({ error: 'Access code must be between 4 and 64 characters.' });
  }

  try {
    fs.mkdirSync(ACCESS_STORE_DIR, { recursive: true, mode: 0o700 });
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = crypto.scryptSync(trimmed, Buffer.from(salt, 'hex'), 64).toString('hex');
    const payload = JSON.stringify({ salt, hash, createdAt: new Date().toISOString() });
    fs.writeFileSync(ACCESS_STORE_PATH, payload, { flag: 'wx', mode: 0o600 });
    clearAttempts(clientKey);
    const token = signAccessToken();
    return res.status(201).json({ token, expiresIn: TOKEN_TTL_SECONDS });
  } catch (err) {
    if (err && err.code === 'EEXIST') {
      return res.status(403).json({ error: 'Access code is already configured.' });
    }
    return res.status(500).json({ error: 'Failed to save access code.' });
  }
});

// Verify passcode and issue short-lived Bearer token
app.post('/api/gbai/unlock', (req, res) => {
  res.set('Cache-Control', 'no-store');
  const clientKey = getClientKey(req);
  if (isRateLimited(clientKey)) {
    return res.status(429).json({ error: 'Too many failed attempts. Please try again in 15 minutes.' });
  }

  if (!isAccessConfigured()) {
    return res.status(409).json({ error: 'Course access code has not been configured yet.' });
  }

  const rawCode = req.body?.code;
  if (!verifyAccessCode(rawCode)) {
    recordFailedAttempt(clientKey);
    return res.status(401).json({ error: 'Incorrect access code. Please try again.' });
  }

  clearAttempts(clientKey);
  const token = signAccessToken();
  return res.json({ token, expiresIn: TOKEN_TTL_SECONDS });
});

// Protected GBAI module content endpoint
app.get('/api/gbai/modules/:moduleId', (req, res) => {
  res.set('Cache-Control', 'no-store');
  if (!isAccessConfigured() || !verifyAccessToken(req.headers.authorization || '')) {
    return res.status(401).json({ error: 'Modules are locked. Please enter the access code.' });
  }

  const moduleId = req.params.moduleId;
  const fileName = Object.prototype.hasOwnProperty.call(GBAI_MODULE_FILES, moduleId)
    ? GBAI_MODULE_FILES[moduleId]
    : null;

  if (!fileName) {
    return res.status(404).json({ error: 'Module not found.' });
  }

  const resolvedPath = path.resolve(GBAI_MODULES_DIR, fileName);
  if (!resolvedPath.startsWith(GBAI_MODULES_DIR + path.sep)) {
    return res.status(403).json({ error: 'Forbidden.' });
  }

  if (!fs.existsSync(resolvedPath)) {
    return res.status(404).json({ error: 'Module file not found.' });
  }

  const html = fs.readFileSync(resolvedPath, 'utf8');
  res.set('Content-Type', 'text/html; charset=utf-8');
  return res.send(html);
});

// Redirect direct /gbai/* module URLs back to the locked course hub
app.get('/gbai/*', (_req, res) => {
  res.redirect('/GBAI.html');
});

// Teaching English Innovatively with AI lock status
app.get('/api/tei-ai/status', (req, res) => {
  res.set('Cache-Control', 'no-store');
  const unlocked = verifyTeiAccessToken(req.headers.authorization || '');
  res.json({ configured: true, unlocked });
});

// Verify passcode and issue short-lived Bearer token for Teaching English Innovatively with AI
app.post('/api/tei-ai/unlock', (req, res) => {
  res.set('Cache-Control', 'no-store');
  const clientKey = `tei:${getClientKey(req)}`;
  if (isRateLimited(clientKey)) {
    return res.status(429).json({ error: 'Too many failed attempts. Please try again in 15 minutes.' });
  }

  const rawCode = req.body?.code;
  if (!verifyTeiAccessCode(rawCode)) {
    recordFailedAttempt(clientKey);
    return res.status(401).json({ error: 'Incorrect access code. Please try again.' });
  }

  clearAttempts(clientKey);
  const token = signTeiAccessToken();
  return res.json({ token, expiresIn: TOKEN_TTL_SECONDS });
});

// Protected Teaching English Innovatively with AI module content endpoint
app.get('/api/tei-ai/modules/:moduleId', (req, res) => {
  res.set('Cache-Control', 'no-store');
  if (!verifyTeiAccessToken(req.headers.authorization || '')) {
    return res.status(401).json({ error: 'Course is locked. Please enter the access code.' });
  }

  const moduleId = req.params.moduleId;
  const fileName = Object.prototype.hasOwnProperty.call(TEI_MODULE_FILES, moduleId)
    ? TEI_MODULE_FILES[moduleId]
    : null;

  if (!fileName) {
    return res.status(404).json({ error: 'Module not found.' });
  }

  const resolvedPath = path.resolve(TEI_DIR, fileName);
  if (!resolvedPath.startsWith(TEI_DIR + path.sep)) {
    return res.status(403).json({ error: 'Forbidden.' });
  }

  if (!fs.existsSync(resolvedPath)) {
    return res.status(404).json({ error: 'Module file not found.' });
  }

  const html = fs.readFileSync(resolvedPath, 'utf8');
  res.set('Content-Type', 'text/html; charset=utf-8');
  return res.send(html);
});

// Serve /assets from public/assets directory
app.use('/assets', express.static(path.join(__dirname, 'public', 'assets')));

// Serve static files from root directory, automatically serving .html files for extensionless routes
app.use(express.static(__dirname, { extensions: ['html'] }));

// Fallback for requests without extensions
app.get('*', (req, res, next) => {
  if (req.path.includes('.')) {
    return next();
  }

  const possibleHtmlPath = path.join(__dirname, `${req.path}.html`);
  if (fs.existsSync(possibleHtmlPath)) {
    return res.sendFile(possibleHtmlPath);
  }

  res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server running on http://0.0.0.0:${PORT}`);
});

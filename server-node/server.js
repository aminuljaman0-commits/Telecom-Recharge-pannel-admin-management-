/**
 * amount-panel — zero-dependency Node server
 *
 *  GET  /api/add?amount=1800[&worker=1][&cid=...][&key=SECRET]   <-- the script's one new call
 *  POST /api/login            {password}
 *  GET  /api/entries          (auth)  -> entries + totals
 *  POST /api/clear            (admin) -> wipe history
 *  POST /api/password         (admin) {role:'mod'|'admin', newPassword}
 *  GET  /api/health
 *
 * Env: PORT, ADMIN_PASS, MOD_PASS, ADD_KEY (optional), DATA_FILE
 */
'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = Number(process.env.PORT || 3000);
const HOST = '0.0.0.0';
const PUBLIC_DIR = path.join(__dirname, 'public');
const DATA_DIR = path.join(__dirname, 'data');
const DATA_FILE = process.env.DATA_FILE || path.join(DATA_DIR, 'data.json');
const ADD_KEY = (process.env.ADD_KEY || '').trim();

const DEFAULT_ADMIN = process.env.ADMIN_PASS || 'admin@2026';
const DEFAULT_MOD = process.env.MOD_PASS || 'mod@2026';

const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12h
const MAX_ENTRIES = 20000;

// ---------------------------------------------------------------- storage

let db = { entries: [], auth: {}, updatedAt: null, memoryOnly: false };
const sessions = new Map(); // token -> {role, exp}

function hashPass(pass, salt) {
  return crypto.createHash('sha256').update(String(salt) + '|' + String(pass)).digest('hex');
}

function makePass(pass) {
  const salt = crypto.randomBytes(8).toString('hex');
  return salt + ':' + hashPass(pass, salt);
}

function checkPass(stored, pass) {
  if (!stored) return false;
  const i = String(stored).indexOf(':');
  if (i < 0) return false;
  const salt = stored.slice(0, i);
  const want = stored.slice(i + 1);
  const got = hashPass(pass, salt);
  try {
    return crypto.timingSafeEqual(Buffer.from(want, 'hex'), Buffer.from(got, 'hex'));
  } catch (e) {
    return false;
  }
}

function loadDB() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    if (fs.existsSync(DATA_FILE)) {
      const raw = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
      db.entries = Array.isArray(raw.entries) ? raw.entries : [];
      db.auth = raw.auth && typeof raw.auth === 'object' ? raw.auth : {};
      db.updatedAt = raw.updatedAt || null;
    }
  } catch (e) {
    console.error('[data] load failed:', e.message);
  }
  if (!db.auth.admin) db.auth.admin = makePass(DEFAULT_ADMIN);
  if (!db.auth.mod) db.auth.mod = makePass(DEFAULT_MOD);
  saveDB();
}

function saveDB() {
  db.updatedAt = new Date().toISOString();
  if (db.memoryOnly) return;
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    const tmp = DATA_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(db, null, 1));
    fs.renameSync(tmp, DATA_FILE);
  } catch (e) {
    db.memoryOnly = true;
    console.error('[data] WRITE FAILED -> memory only (history will reset on restart):', e.message);
  }
}

// ---------------------------------------------------------------- helpers

function send(res, code, body, headers) {
  const isObj = body !== null && typeof body === 'object' && !Buffer.isBuffer(body);
  const payload = isObj ? JSON.stringify(body) : body;
  res.writeHead(code, Object.assign({
    'Content-Type': isObj ? 'application/json; charset=utf-8' : 'text/plain; charset=utf-8',
    'Cache-Control': 'no-store',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  }, headers || {}));
  res.end(payload);
}

function json(res, code, obj) { send(res, code, obj); }

function readBody(req, limit) {
  return new Promise((resolve) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > (limit || 64 * 1024)) { req.destroy(); resolve(null); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try { resolve(JSON.parse(raw)); } catch (e) { resolve(null); }
    });
    req.on('error', () => resolve(null));
  });
}

function sessionOf(req) {
  const h = req.headers['authorization'] || '';
  const m = /^Bearer\s+(.+)$/i.exec(h);
  if (!m) return null;
  const s = sessions.get(m[1]);
  if (!s) return null;
  if (s.exp < Date.now()) { sessions.delete(m[1]); return null; }
  return s;
}

function newSession(role) {
  const token = crypto.randomBytes(24).toString('hex');
  sessions.set(token, { role, exp: Date.now() + SESSION_TTL_MS });
  return token;
}

function num(v) {
  const n = Number(String(v == null ? '' : v).replace(/[^0-9.\-]/g, ''));
  return Number.isFinite(n) ? n : NaN;
}

function totalsOf(entries) {
  const now = new Date();
  const dayKey = now.toISOString().slice(0, 10);
  const monthKey = dayKey.slice(0, 7);
  let total = 0, today = 0, month = 0, count = 0;
  for (const e of entries) {
    const a = Number(e.amount) || 0;
    total += a; count++;
    const k = String(e.at || '');
    if (k.slice(0, 10) === dayKey) today += a;
    if (k.slice(0, 7) === monthKey) month += a;
  }
  return { total: round2(total), today: round2(today), month: round2(month), count };
}

function round2(n) { return Math.round(n * 100) / 100; }

// ---------------------------------------------------------------- static

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.png': 'image/png',
  '.webmanifest': 'application/manifest+json',
};

function serveStatic(req, res, pathname) {
  let rel = decodeURIComponent(pathname);
  if (rel === '/' || rel === '') rel = '/index.html';
  const file = path.join(PUBLIC_DIR, path.normalize(rel).replace(/^(\.\.[/\\])+/, ''));
  if (!file.startsWith(PUBLIC_DIR)) return send(res, 403, 'forbidden');
  fs.readFile(file, (err, buf) => {
    if (err) return send(res, 404, 'not found');
    send(res, 200, buf, { 'Content-Type': MIME[path.extname(file).toLowerCase()] || 'application/octet-stream' });
  });
}

// ---------------------------------------------------------------- routes

async function handleAdd(req, res, url) {
  const q = url.searchParams;
  if (ADD_KEY) {
    const given = q.get('key') || req.headers['x-add-key'] || '';
    if (given !== ADD_KEY) return json(res, 401, { ok: false, error: 'bad key' });
  }
  const amount = num(q.get('amount') != null ? q.get('amount') : q.get('amt'));
  if (!Number.isFinite(amount) || amount <= 0) return json(res, 400, { ok: false, error: 'amount required (>0)' });
  if (amount > 100000000) return json(res, 400, { ok: false, error: 'amount too large' });

  const entry = {
    id: crypto.randomBytes(6).toString('hex'),
    amount: round2(amount),
    at: new Date().toISOString(),
    worker: (q.get('worker') || '').slice(0, 32) || null,
    cid: (q.get('cid') || q.get('customer_id') || '').slice(0, 64) || null,
    note: (q.get('note') || '').slice(0, 120) || null,
    ip: (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').toString().split(',')[0].trim().slice(0, 45),
  };

  db.entries.push(entry);
  if (db.entries.length > MAX_ENTRIES) db.entries.splice(0, db.entries.length - MAX_ENTRIES);
  saveDB();

  const t = totalsOf(db.entries);
  console.log('[add] ' + entry.amount + (entry.worker ? ' w' + entry.worker : '') + ' -> total ' + t.total + ' (' + t.count + ' entries)');
  return json(res, 200, { ok: true, entry, total: t.total, today: t.today, count: t.count });
}

async function handleApi(req, res, url, pathname) {
  if (req.method === 'OPTIONS') return send(res, 204, '');

  if (pathname === '/api/health') {
    const t = totalsOf(db.entries);
    return json(res, 200, { ok: true, total: t.total, count: t.count, memoryOnly: !!db.memoryOnly, time: new Date().toISOString() });
  }

  if (pathname === '/api/add' && (req.method === 'GET' || req.method === 'POST')) {
    return handleAdd(req, res, url);
  }

  if (pathname === '/api/login' && req.method === 'POST') {
    const body = await readBody(req);
    if (!body || !body.password) return json(res, 400, { ok: false, error: 'password required' });
    const pass = String(body.password);
    if (checkPass(db.auth.admin, pass)) return json(res, 200, { ok: true, role: 'admin', token: newSession('admin') });
    if (checkPass(db.auth.mod, pass)) return json(res, 200, { ok: true, role: 'mod', token: newSession('mod') });
    return json(res, 401, { ok: false, error: 'wrong password' });
  }

  if (pathname === '/api/entries' && req.method === 'GET') {
    const s = sessionOf(req);
    if (!s) return json(res, 401, { ok: false, error: 'auth required' });
    const t = totalsOf(db.entries);
    const limit = Math.min(Number(url.searchParams.get('limit') || 500) || 500, 5000);
    const entries = db.entries.slice(-limit).reverse();
    return json(res, 200, { ok: true, role: s.role, totals: t, entries, memoryOnly: !!db.memoryOnly });
  }

  if (pathname === '/api/clear' && req.method === 'POST') {
    const s = sessionOf(req);
    if (!s) return json(res, 401, { ok: false, error: 'auth required' });
    if (s.role !== 'admin') return json(res, 403, { ok: false, error: 'admin only' });
    const n = db.entries.length;
    db.entries = [];
    saveDB();
    console.log('[clear] history cleared (' + n + ' entries)');
    return json(res, 200, { ok: true, cleared: n });
  }

  if (pathname === '/api/password' && req.method === 'POST') {
    const s = sessionOf(req);
    if (!s) return json(res, 401, { ok: false, error: 'auth required' });
    const body = await readBody(req);
    if (!body) return json(res, 400, { ok: false, error: 'bad body' });
    const role = body.role === 'admin' ? 'admin' : 'mod';
    const np = String(body.newPassword || '');
    if (np.length < 4) return json(res, 400, { ok: false, error: 'password min 4 chars' });
    if (role === 'admin') {
      // admin can change its own pass only by proving the current one
      if (!checkPass(db.auth.admin, String(body.currentPassword || ''))) {
        return json(res, 403, { ok: false, error: 'current admin password required' });
      }
    } else if (s.role !== 'admin') {
      return json(res, 403, { ok: false, error: 'admin only' });
    }
    db.auth[role] = makePass(np);
    saveDB();
    console.log('[password] ' + role + ' password changed');
    return json(res, 200, { ok: true, role });
  }

  return json(res, 404, { ok: false, error: 'no such endpoint' });
}

// ---------------------------------------------------------------- server

const server = http.createServer((req, res) => {
  let url;
  try { url = new URL(req.url, 'http://localhost'); } catch (e) { return send(res, 400, 'bad url'); }
  const pathname = url.pathname;

  if (pathname.startsWith('/api/')) {
    handleApi(req, res, url, pathname).catch((e) => {
      console.error('[api] error', e && e.stack ? e.stack : e);
      try { json(res, 500, { ok: false, error: 'server error' }); } catch (x) {}
    });
    return;
  }
  serveStatic(req, res, pathname);
});

process.on('uncaughtException', (e) => console.error('[uncaught]', e && e.stack ? e.stack : e));
process.on('unhandledRejection', (e) => console.error('[unhandled]', e && e.stack ? e.stack : e));

loadDB();
server.listen(PORT, HOST, () => {
  console.log('amount-panel listening on http://' + HOST + ':' + PORT);
  console.log('data file: ' + DATA_FILE + (db.memoryOnly ? '  (MEMORY ONLY!)' : ''));
  console.log('add endpoint: GET /api/add?amount=<n>' + (ADD_KEY ? '&key=<ADD_KEY>' : ''));
});

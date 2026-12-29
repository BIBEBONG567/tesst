const express = require('express');
const multer = require('multer');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const path = require('path');
const fs = require('fs');
const cors = require('cors');
const AdmZip = require('adm-zip');
const db = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'CHANGE_THIS_SECRET_IN_PROD_9f3a2c';
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS = process.env.ADMIN_PASS || '123321';

const uploadDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });

const upload = multer({
  dest: uploadDir,
  limits: { fileSize: 500 * 1024 * 1024 }
});

app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.static(path.join(__dirname, 'public')));

function sha256(s) {
  return crypto.createHash('sha256').update(s).digest('hex');
}

const existingAdmin = db.prepare('SELECT id FROM admins WHERE username = ?').get(ADMIN_USER);
if (!existingAdmin) {
  db.prepare('INSERT INTO admins (username, password_hash) VALUES (?, ?)')
    .run(ADMIN_USER, sha256(ADMIN_PASS));
}

function requireAdmin(req, res, next) {
  try {
    const auth = req.headers.authorization || '';
    const token = auth.replace(/^Bearer\s+/i, '');
    const payload = jwt.verify(token, JWT_SECRET);
    if (payload.role !== 'admin') throw new Error('not admin');
    next();
  } catch (e) {
    res.status(401).json({ error: 'unauthorized' });
  }
}

function requireSession(req, res, next) {
  const token = req.headers['x-session-token'];
  if (!token) return res.status(401).json({ error: 'missing session token' });
  const session = db.prepare('SELECT * FROM sessions WHERE token = ?').get(token);
  if (!session) return res.status(401).json({ error: 'bad session' });
  const license = db.prepare('SELECT * FROM licenses WHERE id = ?').get(session.license_id);
  if (!license || !license.active) return res.status(403).json({ error: 'license revoked' });
  if (license.expires_at < Date.now()) return res.status(403).json({ error: 'license expired' });
  req.session = session;
  req.license = license;
  next();
}

// ================= ADMIN AUTH =================
app.post('/api/admin/login', (req, res) => {
  const { username, password } = req.body || {};
  const row = db.prepare('SELECT * FROM admins WHERE username = ?').get(username);
  if (!row || row.password_hash !== sha256(password || ''))
    return res.status(401).json({ error: 'bad credentials' });
  const token = jwt.sign({ role: 'admin', uid: row.id }, JWT_SECRET, { expiresIn: '12h' });
  res.json({ token });
});

// ================= KEYS =================
app.post('/api/admin/keys', requireAdmin, (req, res) => {
  const { days = 30, count = 1 } = req.body || {};
  const created = [];
  const stmt = db.prepare('INSERT INTO licenses (key, created_at, expires_at) VALUES (?, ?, ?)');
  const now = Date.now();
  for (let i = 0; i < count; i++) {
    const raw = crypto.randomBytes(4).toString('hex').toUpperCase();
    const key = raw.match(/.{4}/g).join('-');
    stmt.run(key, now, now + days * 86400000);
    created.push(key);
  }
  res.json({ keys: created });
});

app.get('/api/admin/keys', requireAdmin, (req, res) => {
  res.json(db.prepare('SELECT * FROM licenses ORDER BY id DESC').all());
});

app.delete('/api/admin/keys/:id', requireAdmin, (req, res) => {
  db.prepare('UPDATE licenses SET active = 0 WHERE id = ?').run(req.params.id);
  res.json({ ok: true });
});

app.delete('/api/admin/keys/:id/delete', requireAdmin, (req, res) => {
  db.prepare('DELETE FROM licenses WHERE id = ?').run(req.params.id);
  db.prepare('DELETE FROM key_payloads WHERE license_id = ?').run(req.params.id);
  res.json({ ok: true });
});

app.post('/api/admin/keys/:id/reset-hwid', requireAdmin, (req, res) => {
  db.prepare('UPDATE licenses SET hwid = NULL WHERE id = ?').run(req.params.id);
  res.json({ ok: true });
});

app.delete('/api/admin/keys/purge', requireAdmin, (req, res) => {
  db.prepare('DELETE FROM licenses WHERE active = 0').run();
  res.json({ ok: true });
});

// ================= KEY <-> PAYLOAD =================
app.post('/api/admin/keys/:id/assign', requireAdmin, (req, res) => {
  const { payload_id } = req.body || {};
  if (!payload_id) return res.status(400).json({ error: 'payload_id required' });
  db.prepare('INSERT OR IGNORE INTO key_payloads (license_id, payload_id) VALUES (?, ?)')
    .run(req.params.id, payload_id);
  res.json({ ok: true });
});

app.delete('/api/admin/keys/:id/clear', requireAdmin, (req, res) => {
  db.prepare('DELETE FROM key_payloads WHERE license_id = ?').run(req.params.id);
  res.json({ ok: true });
});

app.get('/api/admin/keys/:id/payloads', requireAdmin, (req, res) => {
  const rows = db.prepare('SELECT payload_id FROM key_payloads WHERE license_id = ?').all(req.params.id);
  res.json(rows.map(r => r.payload_id));
});

// ================= PAYLOAD UPLOAD =================
app.post('/api/admin/payload', requireAdmin, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'no file' });

  const original = req.file.originalname || 'payload.zip';
  const name = req.body.name || original;
  const entry = (req.body.entry || '').replace(/\\/g, '/').replace(/^\/+/, '');

  const finalName = `${Date.now()}_${original.replace(/[^\w.\-]/g, '_')}`;
  const destPath = path.join(uploadDir, finalName);
  fs.renameSync(req.file.path, destPath);

  // Validate ZIP + entry if possible
  let fileCount = 0;
  try {
    const zip = new AdmZip(destPath);
    const entries = zip.getEntries();
    fileCount = entries.filter(e => !e.isDirectory).length;
    if (entry) {
      const found = entries.find(e => !e.isDirectory &&
        e.entryName.replace(/\\/g, '/') === entry);
      if (!found) {
        fs.unlinkSync(destPath);
        return res.status(400).json({ error: 'entry not found in zip', entry });
      }
    }
  } catch (e) {
    fs.unlinkSync(destPath);
    return res.status(400).json({ error: 'invalid zip file' });
  }

  const info = db.prepare(
    'INSERT INTO payloads (name, filename, uploaded_at, entry) VALUES (?, ?, ?, ?)'
  ).run(name, finalName, Date.now(), entry);

  res.json({ ok: true, id: info.lastInsertRowid, name, entry, filename: finalName, files: fileCount });
});

app.get('/api/admin/payloads', requireAdmin, (req, res) => {
  res.json(db.prepare('SELECT * FROM payloads WHERE active = 1 ORDER BY id DESC').all());
});

app.delete('/api/admin/payload/:id', requireAdmin, (req, res) => {
  const payload = db.prepare('SELECT * FROM payloads WHERE id = ?').get(req.params.id);
  if (payload) {
    const fp = path.join(uploadDir, payload.filename);
    if (fs.existsSync(fp)) {
      try { fs.unlinkSync(fp); } catch (e) {}
    }
    db.prepare('DELETE FROM payloads WHERE id = ?').run(req.params.id);
    db.prepare('DELETE FROM key_payloads WHERE payload_id = ?').run(req.params.id);
  }
  res.json({ ok: true });
});

// ================= CLIENT: ACTIVATE =================
app.post('/api/activate', (req, res) => {
  const { key, hwid } = req.body || {};
  if (!key || !hwid) return res.status(400).json({ error: 'missing fields' });

  const row = db.prepare('SELECT * FROM licenses WHERE key = ?').get(key);
  if (!row) return res.status(404).json({ error: 'key not found' });
  if (!row.active) return res.status(403).json({ error: 'key revoked' });
  if (row.expires_at < Date.now()) return res.status(403).json({ error: 'key expired' });
  if (row.hwid && row.hwid !== hwid) return res.status(403).json({ error: 'hwid mismatch' });

  if (!row.hwid) {
    db.prepare('UPDATE licenses SET hwid = ? WHERE id = ?').run(hwid, row.id);
  }

  const token = crypto.randomBytes(32).toString('hex');
  db.prepare('INSERT INTO sessions (token, license_id, hwid, ip, created_at) VALUES (?, ?, ?, ?, ?)')
    .run(token, row.id, hwid, req.ip || '', Date.now());

  res.json({
    ok: true,
    token,
    expires_at: row.expires_at,
    license_id: row.id
  });
});

// ================= CLIENT: PAYLOADS =================
app.get('/api/payloads', requireSession, (req, res) => {
  const rows = db.prepare(`
    SELECT p.id, p.name, p.entry
    FROM payloads p
    JOIN key_payloads kp ON p.id = kp.payload_id
    WHERE kp.license_id = ? AND p.active = 1
    ORDER BY p.id DESC
  `).all(req.session.license_id);
  res.json(rows);
});

// Legacy single-file endpoint (base64) — vẫn giữ để loader cũ chạy được
app.get('/api/payload/:id', requireSession, (req, res) => {
  const allowed = db.prepare(
    'SELECT * FROM key_payloads WHERE license_id = ? AND payload_id = ?'
  ).get(req.session.license_id, req.params.id);
  if (!allowed) return res.status(403).json({ error: 'unauthorized payload' });

  const payload = db.prepare('SELECT * FROM payloads WHERE id = ? AND active = 1').get(req.params.id);
  if (!payload) return res.status(404).json({ error: 'payload not found' });

  const fp = path.join(uploadDir, payload.filename);
  if (!fs.existsSync(fp)) return res.status(404).json({ error: 'file missing' });

  res.json({
    name: payload.name,
    filename: payload.filename,
    entry: payload.entry || '',
    data: fs.readFileSync(fp).toString('base64')
  });
});

// ================= CLIENT: VFS MANIFEST =================
app.get('/api/payload/:id/manifest', requireSession, (req, res) => {
  const allowed = db.prepare(
    'SELECT * FROM key_payloads WHERE license_id = ? AND payload_id = ?'
  ).get(req.session.license_id, req.params.id);
  if (!allowed) return res.status(403).json({ error: 'unauthorized payload' });

  const payload = db.prepare('SELECT * FROM payloads WHERE id = ? AND active = 1').get(req.params.id);
  if (!payload) return res.status(404).json({ error: 'payload not found' });

  const fp = path.join(uploadDir, payload.filename);
  if (!fs.existsSync(fp)) return res.status(404).json({ error: 'file missing' });

  let files = [];
  try {
    const zip = new AdmZip(fp);
    files = zip.getEntries()
      .filter(e => !e.isDirectory)
      .map(e => ({
        path: e.entryName.replace(/\\/g, '/'),
        size: e.header.size
      }));
  } catch (e) {
    return res.status(500).json({ error: 'zip read failed' });
  }

  res.json({
    name: payload.name,
    entry: payload.entry || '',
    files
  });
});

// ================= CLIENT: VFS FILE =================
app.get('/api/payload/:id/file', requireSession, (req, res) => {
  const allowed = db.prepare(
    'SELECT * FROM key_payloads WHERE license_id = ? AND payload_id = ?'
  ).get(req.session.license_id, req.params.id);
  if (!allowed) return res.status(403).json({ error: 'unauthorized payload' });

  const payload = db.prepare('SELECT * FROM payloads WHERE id = ? AND active = 1').get(req.params.id);
  if (!payload) return res.status(404).json({ error: 'payload not found' });

  const rel = (req.query.path || '').toString().replace(/\\/g, '/').replace(/^\/+/, '');
  if (!rel) return res.status(400).json({ error: 'path required' });

  const fp = path.join(uploadDir, payload.filename);
  if (!fs.existsSync(fp)) return res.status(404).json({ error: 'file missing' });

  let data = null;
  try {
    const zip = new AdmZip(fp);
    let entry = zip.getEntry(rel);
    if (!entry) entry = zip.getEntry(rel.replace(/\//g, '\\'));
    if (!entry) {
      // case-insensitive fallback
      const lower = rel.toLowerCase();
      entry = zip.getEntries().find(e => !e.isDirectory &&
        e.entryName.replace(/\\/g, '/').toLowerCase() === lower);
    }
    if (!entry || entry.isDirectory) return res.status(404).json({ error: 'file not found in zip' });
    data = entry.getData();
  } catch (e) {
    return res.status(500).json({ error: 'zip read failed' });
  }

  res.set('Content-Type', 'application/octet-stream');
  res.set('Content-Length', String(data.length));
  res.send(data);
});

// ================= HEALTH =================
app.get('/api/health', (req, res) => {
  res.json({ ok: true, time: Date.now() });
});

// ================= START =================
app.listen(PORT, '0.0.0.0', () => {
  console.log(`[license-server] running on port ${PORT}`);
});

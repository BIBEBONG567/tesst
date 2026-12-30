// server.js — License Server + Payload folder distributor
const express = require('express');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const AdmZip = require('adm-zip');
const {
  db,
  createLicense,
  getLicenseByKey,
  createSession,
  getSession,
  getPayloadsForLicense,
  getPayload,
  linkKeyPayload,
} = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_KEY = process.env.ADMIN_KEY || 'CHANGE_ME_ADMIN_KEY';

const uploadDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });
const tmpDir = path.join(uploadDir, '_tmp');
if (!fs.existsSync(tmpDir)) fs.mkdirSync(tmpDir, { recursive: true });

const upload = multer({
  dest: tmpDir,
  limits: { fileSize: 300 * 1024 * 1024 },
});

app.use(express.json({ limit: '10mb' }));

function requireAdmin(req, res, next) {
  const key = req.headers['x-admin-key'] || req.query.admin_key;
  if (key !== ADMIN_KEY) return res.status(401).json({ error: 'Unauthorized' });
  next();
}
function requireSession(req, res, next) {
  const tok = req.headers['x-session-token'];
  const s = getSession(tok);
  if (!s) return res.status(401).json({ error: 'Invalid or expired session' });
  req.session = s;
  next();
}

function listFolderFiles(root, base = '') {
  const out = [];
  const entries = fs.readdirSync(root, { withFileTypes: true });
  for (const ent of entries) {
    const rel = base ? base + '/' + ent.name : ent.name;
    const abs = path.join(root, ent.name);
    if (ent.isDirectory()) out.push(...listFolderFiles(abs, rel));
    else out.push(rel);
  }
  return out;
}
function safeEntry(entry) {
  if (!entry) return false;
  if (entry.includes('..')) return false;
  if (path.isAbsolute(entry)) return false;
  return true;
}

// ================= PUBLIC =================
app.post('/api/activate', (req, res) => {
  const { key, hwid } = req.body || {};
  if (!key) return res.status(400).json({ error: 'Thiếu key' });

  const lic = getLicenseByKey(key);
  if (!lic) return res.status(404).json({ error: 'Key không tồn tại' });
  if (lic.expires_at < Date.now()) return res.status(403).json({ error: 'Key hết hạn' });

  if (lic.hwid && lic.hwid !== hwid) {
    return res.status(403).json({ error: 'Key đã gắn với máy khác' });
  }
  if (!lic.hwid && hwid) {
    db.prepare('UPDATE licenses SET hwid = ?, activated_at = ? WHERE id = ?')
      .run(hwid, Date.now(), lic.id);
  }

  const token = createSession(lic.id, hwid);
  res.json({ token, expires_at: lic.expires_at, license_id: lic.id });
});

app.get('/api/payloads', requireSession, (req, res) => {
  const list = getPayloadsForLicense(req.session.license_id);
  res.json(list.map(p => ({
    id: p.id,
    name: p.name,
    is_folder: p.is_folder,
    entry: p.entry,
  })));
});

app.get('/api/payload/:id', requireSession, (req, res) => {
  const row = getPayload(req.params.id);
  if (!row) return res.status(404).json({ error: 'Không tìm thấy payload' });

  const allowed = db.prepare(
    'SELECT 1 FROM key_payloads WHERE license_id = ? AND payload_id = ?'
  ).get(req.session.license_id, row.id);
  if (!allowed) return res.status(403).json({ error: 'Key không có quyền tải payload này' });

  if (row.is_folder) {
    const dir = path.join(uploadDir, String(row.id));
    if (!fs.existsSync(dir)) {
      return res.status(404).json({ error: 'Thư mục payload không tồn tại' });
    }
    const files = [];
    for (const rel of listFolderFiles(dir)) {
      const abs = path.join(dir, rel);
      const buf = fs.readFileSync(abs);
      const b64 = buf.toString('base64');
      if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) {
        console.error('[warn] base64 invalid for', rel);
      }
      files.push({ path: rel, data: b64, size: buf.length });
    }
    return res.json({
      is_folder: 1,
      entry: row.entry || 'Launcher.exe',
      name: row.name,
      files,
    });
  }

  const fp = path.join(uploadDir, row.filename);
  if (!fs.existsSync(fp)) return res.status(404).json({ error: 'File không tồn tại' });
  const buf = fs.readFileSync(fp);
  res.json({ is_folder: 0, name: row.name, data: buf.toString('base64') });
});

// ================= ADMIN =================
app.post('/api/admin/keys', requireAdmin, (req, res) => {
  const days = parseInt(req.body.days) || 30;
  const key = req.body.key || null;
  try {
    res.json(createLicense(days, key));
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});
app.get('/api/admin/keys', requireAdmin, (req, res) => {
  res.json(db.prepare('SELECT * FROM licenses ORDER BY id DESC').all());
});
app.delete('/api/admin/keys/:id', requireAdmin, (req, res) => {
  db.prepare('UPDATE licenses SET active = 0 WHERE id = ?').run(req.params.id);
  res.json({ ok: true });
});

app.post('/api/admin/payloads', requireAdmin, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Thiếu file' });
  const name = (req.body.name || req.file.originalname).trim();
  const dest = path.join(uploadDir, req.file.filename);
  fs.renameSync(req.file.path, dest);

  const info = db.prepare(
    'INSERT INTO payloads (name, filename, uploaded_at, active, is_folder) VALUES (?, ?, ?, 1, 0)'
  ).run(name, req.file.filename, Date.now());

  res.json({ id: info.lastInsertRowid, name, is_folder: 0 });
});

app.post('/api/admin/payloads/folder', requireAdmin, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Thiếu file zip' });

  const entry = (req.body.entry || 'Launcher.exe').trim();
  const name = (req.body.name || req.file.originalname.replace(/\.zip$/i, '')).trim();

  if (!safeEntry(entry)) {
    fs.unlinkSync(req.file.path);
    return res.status(400).json({ error: 'entry không hợp lệ' });
  }

  const info = db.prepare(
    `INSERT INTO payloads (name, filename, uploaded_at, active, entry, is_folder, zip_path)
     VALUES (?, ?, ?, 1, ?, 1, ?)`
  ).run(name, req.file.originalname, Date.now(), entry, req.file.path);

  const id = info.lastInsertRowid;
  const dir = path.join(uploadDir, String(id));

  try {
    fs.mkdirSync(dir, { recursive: true });
    const zip = new AdmZip(req.file.path);
    zip.extractAllTo(dir, true);
  } catch (e) {
    return res.status(500).json({ error: 'Giải nén thất bại: ' + e.message });
  } finally {
    try { fs.unlinkSync(req.file.path); } catch (_) {}
  }

  const entryFull = path.join(dir, entry);
  if (!fs.existsSync(entryFull)) {
    return res.status(400).json({
      error: `Không tìm thấy "${entry}" trong zip. Có: ${fs.readdirSync(dir).join(', ')}`,
    });
  }

  db.prepare('UPDATE payloads SET zip_path = ? WHERE id = ?').run(dir, id);

  res.json({
    id,
    name,
    entry,
    is_folder: 1,
    files: listFolderFiles(dir),
  });
});

app.get('/api/admin/payloads', requireAdmin, (req, res) => {
  res.json(db.prepare('SELECT * FROM payloads ORDER BY id DESC').all());
});
app.delete('/api/admin/payloads/:id', requireAdmin, (req, res) => {
  db.prepare('UPDATE payloads SET active = 0 WHERE id = ?').run(req.params.id);
  res.json({ ok: true });
});

app.post('/api/admin/key-payloads', requireAdmin, (req, res) => {
  const { key, payload_id } = req.body || {};
  if (!key || !payload_id) return res.status(400).json({ error: 'Thiếu key hoặc payload_id' });
  try {
    linkKeyPayload(key, payload_id);
    res.json({ ok: true });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});
app.get('/api/admin/key-payloads/:key', requireAdmin, (req, res) => {
  const lic = getLicenseByKey(req.params.key);
  if (!lic) return res.status(404).json({ error: 'Key không tồn tại' });
  res.json(getPayloadsForLicense(lic.id));
});

app.get('/', (req, res) => {
  res.json({ ok: true, service: 'license-server', version: '2.1' });
});

app.listen(PORT, () => {
  console.log(`[server] listening on :${PORT}`);
  console.log(`[server] uploadDir = ${uploadDir}`);
  console.log(`[server] ADMIN_KEY = ${ADMIN_KEY === 'CHANGE_ME_ADMIN_KEY' ? '(chưa đổi!)' : '***'}`);
});

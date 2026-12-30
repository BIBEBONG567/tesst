// db.js — SQLite cho license server, đã hỗ trợ payload dạng folder
const Database = require('better-sqlite3');
const path = require('path');

const db = new Database(path.join(__dirname, 'data.db'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

// ======================== SCHEMA ========================
db.exec(`
CREATE TABLE IF NOT EXISTS licenses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  key TEXT UNIQUE NOT NULL,
  hwid TEXT DEFAULT '',
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  activated_at INTEGER DEFAULT 0,
  active INTEGER DEFAULT 1
);

CREATE TABLE IF NOT EXISTS payloads (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  filename TEXT DEFAULT '',
  uploaded_at INTEGER NOT NULL,
  active INTEGER DEFAULT 1,
  entry TEXT DEFAULT '',
  is_folder INTEGER DEFAULT 0,
  zip_path TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS key_payloads (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  license_id INTEGER NOT NULL,
  payload_id INTEGER NOT NULL,
  UNIQUE(license_id, payload_id),
  FOREIGN KEY(license_id) REFERENCES licenses(id) ON DELETE CASCADE,
  FOREIGN KEY(payload_id) REFERENCES payloads(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token TEXT UNIQUE NOT NULL,
  license_id INTEGER NOT NULL,
  hwid TEXT DEFAULT '',
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  FOREIGN KEY(license_id) REFERENCES licenses(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sessions_token ON sessions(token);
CREATE INDEX IF NOT EXISTS idx_key_payloads_license ON key_payloads(license_id);
`);

// ======================== MIGRATE ========================
(function migrateFolderPayload() {
  const cols = db.prepare("PRAGMA table_info(payloads)").all();
  const have = new Set(cols.map(c => c.name));
  const add = [
    ['entry',     "TEXT DEFAULT ''"],
    ['is_folder', "INTEGER DEFAULT 0"],
    ['zip_path',  "TEXT DEFAULT ''"],
  ];
  for (const [name, ddl] of add) {
    if (!have.has(name)) {
      db.exec(`ALTER TABLE payloads ADD COLUMN ${name} ${ddl}`);
      console.log('[migrate] payloads + ' + name);
    }
  }
})();

// ======================== HELPERS ========================
function generateKey(prefix = 'KEY') {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const seg = () => Array.from({ length: 4 }, () => chars[Math.floor(Math.random() * chars.length)]).join('');
  return `${prefix}-${seg()}-${seg()}-${seg()}`;
}

function generateToken() {
  const crypto = require('crypto');
  return crypto.randomBytes(32).toString('hex');
}

function createLicense(days = 30, key = null) {
  const k = key || generateKey();
  const now = Date.now();
  const exp = now + days * 24 * 60 * 60 * 1000;
  const info = db.prepare(
    'INSERT INTO licenses (key, created_at, expires_at) VALUES (?, ?, ?)'
  ).run(k, now, exp);
  return db.prepare('SELECT * FROM licenses WHERE id = ?').get(info.lastInsertRowid);
}

function getLicenseByKey(key) {
  return db.prepare('SELECT * FROM licenses WHERE key = ? AND active = 1').get(key);
}

function getLicenseById(id) {
  return db.prepare('SELECT * FROM licenses WHERE id = ?').get(id);
}

function createSession(licenseId, hwid, days = 7) {
  const tok = generateToken();
  const now = Date.now();
  const exp = now + days * 24 * 60 * 60 * 1000;
  db.prepare(
    'INSERT INTO sessions (token, license_id, hwid, created_at, expires_at) VALUES (?, ?, ?, ?, ?)'
  ).run(tok, licenseId, hwid || '', now, exp);
  return tok;
}

function getSession(token) {
  if (!token) return null;
  const s = db.prepare('SELECT * FROM sessions WHERE token = ?').get(token);
  if (!s) return null;
  if (s.expires_at < Date.now()) {
    db.prepare('DELETE FROM sessions WHERE id = ?').run(s.id);
    return null;
  }
  return s;
}

function getPayloadsForLicense(licenseId) {
  return db.prepare(`
    SELECT p.* FROM payloads p
    INNER JOIN key_payloads kp ON kp.payload_id = p.id
    WHERE kp.license_id = ? AND p.active = 1
    ORDER BY p.id ASC
  `).all(licenseId);
}

function getPayload(id) {
  return db.prepare('SELECT * FROM payloads WHERE id = ? AND active = 1').get(id);
}

function linkKeyPayload(key, payloadId) {
  const lic = getLicenseByKey(key);
  if (!lic) throw new Error('Key không tồn tại');
  db.prepare(
    'INSERT OR IGNORE INTO key_payloads (license_id, payload_id) VALUES (?, ?)'
  ).run(lic.id, payloadId);
  return true;
}

module.exports = {
  db,
  generateKey,
  generateToken,
  createLicense,
  getLicenseByKey,
  getLicenseById,
  createSession,
  getSession,
  getPayloadsForLicense,
  getPayload,
  linkKeyPayload,
};

const path = require('path'), crypto = require('crypto');
const bcrypt = require('bcryptjs'), Database = require('better-sqlite3');
const db = new Database(path.join(process.env.DATA_DIR || __dirname, 'elsa.sqlite'), { fileMustExist: true });
const user = db.prepare('SELECT id FROM users WHERE email=?').get((process.argv[2] || '').toLowerCase());
if (!user) { console.error('Usage: node reset-password.js <existing email>'); process.exit(1); }
const password = crypto.randomBytes(12).toString('base64url');
db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(bcrypt.hashSync(password, 12), user.id);
db.prepare("DELETE FROM session_store WHERE json_extract(sess,'$.user.id')=?").run(user.id);
console.log(`New password (shown once): ${password}`);

const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const multer = require('multer');
const archiver = require('archiver');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { execFile } = require('child_process');
const { promisify } = require('util');
const execFileAsync = promisify(execFile);

const app = express();
const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const DATA_DIR = process.env.DATA_DIR || ROOT;
const UPLOAD_DIR = path.join(DATA_DIR, 'uploads');
fs.mkdirSync(UPLOAD_DIR, { recursive: true });
const db = new Database(path.join(DATA_DIR, 'elsa.sqlite'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS apps (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, slug TEXT NOT NULL UNIQUE,
 developer TEXT NOT NULL, category TEXT NOT NULL, platform TEXT NOT NULL,
 description TEXT NOT NULL, version TEXT NOT NULL, icon TEXT DEFAULT '', screenshots TEXT DEFAULT '[]',
 file_name TEXT NOT NULL, original_file_name TEXT NOT NULL, file_size INTEGER NOT NULL,
 downloads INTEGER NOT NULL DEFAULT 0, views INTEGER NOT NULL DEFAULT 0, featured INTEGER NOT NULL DEFAULT 0,
 status TEXT NOT NULL DEFAULT 'published', created_by INTEGER REFERENCES users(id),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS versions (
 id INTEGER PRIMARY KEY AUTOINCREMENT, app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
 version TEXT NOT NULL, file_name TEXT NOT NULL, original_file_name TEXT NOT NULL,
 file_size INTEGER NOT NULL, changelog TEXT DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS reviews (
 id INTEGER PRIMARY KEY AUTOINCREMENT, app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, rating INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5),
 body TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(app_id,user_id)
);
CREATE TABLE IF NOT EXISTS favourites (
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY(user_id,app_id)
);
CREATE TABLE IF NOT EXISTS download_events (
 id INTEGER PRIMARY KEY AUTOINCREMENT, app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
 user_id INTEGER REFERENCES users(id) ON DELETE SET NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS app_reports (
 id INTEGER PRIMARY KEY AUTOINCREMENT, app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
 user_id INTEGER REFERENCES users(id) ON DELETE SET NULL, reason TEXT NOT NULL, details TEXT DEFAULT '',
 status TEXT NOT NULL DEFAULT 'open', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS audit_log (
 id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
 action TEXT NOT NULL, entity_type TEXT NOT NULL, entity_id INTEGER, details TEXT DEFAULT '',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS security_scans (
 id INTEGER PRIMARY KEY AUTOINCREMENT, app_id INTEGER REFERENCES apps(id) ON DELETE CASCADE,
 file_name TEXT NOT NULL, sha256 TEXT NOT NULL, scanner TEXT NOT NULL, status TEXT NOT NULL,
 details TEXT DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS session_store (sid TEXT PRIMARY KEY, sess TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_apps_status_created ON apps(status,created_at DESC);
CREATE INDEX IF NOT EXISTS idx_apps_category ON apps(category);
CREATE INDEX IF NOT EXISTS idx_download_events_created ON download_events(created_at);
`);

// Lightweight schema migration for existing installations.
const appColumns = db.prepare('PRAGMA table_info(apps)').all().map(c => c.name);
if (!appColumns.includes('views')) db.exec('ALTER TABLE apps ADD COLUMN views INTEGER NOT NULL DEFAULT 0');
if (!appColumns.includes('sha256')) db.exec('ALTER TABLE apps ADD COLUMN sha256 TEXT DEFAULT NULL');
if (!appColumns.includes('scan_status')) db.exec("ALTER TABLE apps ADD COLUMN scan_status TEXT NOT NULL DEFAULT 'not_scanned'");

const versionColumns = db.prepare('PRAGMA table_info(versions)').all().map(c => c.name);
if (!versionColumns.includes('status')) db.transaction(() => {
  db.exec("ALTER TABLE versions ADD COLUMN status TEXT NOT NULL DEFAULT 'pending'; ALTER TABLE versions ADD COLUMN scan_status TEXT NOT NULL DEFAULT 'not_scanned'; ALTER TABLE versions ADD COLUMN sha256 TEXT");
  db.exec("UPDATE versions SET scan_status=COALESCE((SELECT status FROM security_scans s WHERE s.file_name=versions.file_name ORDER BY s.id DESC LIMIT 1),'not_scanned')");
  // Older builds stored a release's scan result on the app's original file. Force a rescan.
  db.exec("UPDATE apps SET scan_status='not_scanned' WHERE id IN (SELECT app_id FROM versions)");
})();

const DEFAULT_PASSWORD = 'ChangeMe123!';
const production = process.env.NODE_ENV === 'production';
const adminEmail = (process.env.ADMIN_EMAIL || 'admin@elsasoftware.local').toLowerCase();
const envPassword = process.env.ADMIN_PASSWORD;
const strong = envPassword && envPassword.length >= 12 && envPassword !== DEFAULT_PASSWORD;
function newAdminPassword() {
  if (strong) return envPassword;
  if (production) throw new Error('Set ADMIN_PASSWORD (12+ characters) in production.');
  const generated = crypto.randomBytes(12).toString('base64url');
  console.log(`Generated administrator password (shown once): ${generated}`);
  return generated;
}
// Replace the old public default on existing installations.
for (const u of db.prepare("SELECT id,email,password_hash FROM users WHERE role='admin'").all()) {
  if (!bcrypt.compareSync(DEFAULT_PASSWORD, u.password_hash)) continue;
  console.log(`Replacing default password for ${u.email}`);
  db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(bcrypt.hashSync(newAdminPassword(), 12), u.id);
  db.exec('DELETE FROM session_store');
}
if (!db.prepare('SELECT id FROM users WHERE email=?').get(adminEmail)) {
  db.prepare('INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,?)').run('Elsa Administrator', adminEmail, bcrypt.hashSync(newAdminPassword(), 12), 'admin');
}

if (process.env.NODE_ENV === 'production' && (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32)) throw new Error('Set a SESSION_SECRET of at least 32 characters in production.');
class SQLiteSessionStore extends session.Store {
 get(sid,cb){try{const row=db.prepare('SELECT sess,expires FROM session_store WHERE sid=?').get(sid);if(!row||row.expires<Date.now())return cb(null,null);cb(null,JSON.parse(row.sess))}catch(e){cb(e)}}
 set(sid,sess,cb=()=>{}){try{const expires=sess.cookie?.expires?new Date(sess.cookie.expires).getTime():Date.now()+7*86400000;db.prepare('INSERT INTO session_store(sid,sess,expires) VALUES(?,?,?) ON CONFLICT(sid) DO UPDATE SET sess=excluded.sess,expires=excluded.expires').run(sid,JSON.stringify(sess),expires);cb()}catch(e){cb(e)}}
 destroy(sid,cb=()=>{}){try{db.prepare('DELETE FROM session_store WHERE sid=?').run(sid);cb()}catch(e){cb(e)}}
 touch(sid,sess,cb=()=>{}){this.set(sid,sess,cb)}
}
app.disable('x-powered-by');
// Trust only the configured reverse-proxy hop in production so secure cookies
// work behind common HTTPS load balancers without trusting arbitrary clients.
const trustProxy = process.env.TRUST_PROXY;
app.set('trust proxy', trustProxy === undefined ? (process.env.NODE_ENV === 'production' ? 1 : false) : (trustProxy === 'true' ? true : trustProxy === 'false' ? false : Number.isNaN(Number(trustProxy)) ? trustProxy : Number(trustProxy))); 
app.use(helmet({ contentSecurityPolicy: { directives: { upgradeInsecureRequests: process.env.NODE_ENV === 'production' ? [] : null } } }));
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true }));
app.use(session({ store: new SQLiteSessionStore(), secret: process.env.SESSION_SECRET || 'replace-this-session-secret-before-deployment', resave: false, saveUninitialized: false, cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 1000*60*60*24*7 } }));
app.use('/api', rateLimit({ windowMs: 15*60*1000, limit: 300, standardHeaders: 'draft-7', legacyHeaders: false }));
app.get('/api/csrf', (req,res) => { req.session.csrf ||= crypto.randomBytes(24).toString('hex'); res.json({ token: req.session.csrf }); });
app.use('/api', (req,res,next) => ['GET','HEAD','OPTIONS'].includes(req.method) || (req.session.csrf && req.get('x-csrf-token') === req.session.csrf) ? next() : res.status(403).json({error:'Security token expired. Please try again.'}));
app.use(express.static(path.join(ROOT, 'public')));

const storage = multer.diskStorage({
 destination: (_req, _file, cb) => cb(null, UPLOAD_DIR),
 filename: (_req, file, cb) => cb(null, `${Date.now()}-${crypto.randomBytes(8).toString('hex')}${path.extname(file.originalname).toLowerCase()}`)
});
const allowed = new Set(['.apk','.aab','.exe','.msi','.zip','.dmg','.deb','.rpm']);
const upload = multer({ storage, limits: { fileSize: 1024*1024*1024 }, fileFilter: (_req,file,cb) => {
 const ext = path.extname(file.originalname).toLowerCase();
 if (file.fieldname === 'icon') {
   if (!['.png','.jpg','.jpeg','.webp'].includes(ext) || !/^image\/(png|jpeg|webp)$/.test(file.mimetype)) return cb(new Error('App icons must be PNG, JPG or WebP images.'));
 } else if (!allowed.has(ext)) return cb(new Error('Unsupported file type. Allowed: APK, AAB, EXE, MSI, ZIP, DMG, DEB and RPM.'));
 cb(null,true);
}});

const safeUser = u => u && ({ id:u.id, name:u.name, email:u.email, role:u.role });
const currentUser = req => req.session.user || null;
const requireAuth = (req,res,next) => currentUser(req) ? next() : res.status(401).json({error:'Please sign in first.'});
const requireAdmin = (req,res,next) => currentUser(req)?.role === 'admin' ? next() : res.status(403).json({error:'Administrator access required.'});
const slugify = s => s.toLowerCase().trim().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'').slice(0,70);
const appSelect = `SELECT a.*, COALESCE(ROUND(AVG(r.rating),1),0) rating, COUNT(r.id) review_count FROM apps a LEFT JOIN reviews r ON r.app_id=a.id`;
const audit = (req, action, entityType, entityId, details='') => db.prepare('INSERT INTO audit_log(actor_id,action,entity_type,entity_id,details) VALUES(?,?,?,?,?)').run(currentUser(req)?.id||null,action,entityType,entityId,String(details).slice(0,1000));
const wrap = fn => (req,res,next) => Promise.resolve(fn(req,res,next)).catch(next);
const loginLimit = rateLimit({ windowMs: 15*60*1000, limit: 10, skipSuccessfulRequests: true, message: {error:'Too many attempts. Try again in 15 minutes.'} });
const uploadLimit = rateLimit({ windowMs: 60*60*1000, limit: 10, keyGenerator: req => String(req.session.user.id), message: {error:'Upload limit reached. Try again later.'} });
const QUOTA = Number(process.env.MAX_USER_STORAGE_MB || 5120) * 1024 * 1024;
const ICON_MAX = 2*1024*1024;
const passed = status => status === 'clean' || status === 'manual';
const removeUpload = name => { if (name) fs.rmSync(path.join(UPLOAD_DIR, path.basename(name)), { force:true }); };
const usedBytes = userId => db.prepare(`SELECT COALESCE(SUM(size),0) n FROM (
  SELECT file_name, file_size size FROM apps WHERE created_by=? AND scan_status!='infected'
  UNION SELECT v.file_name, v.file_size FROM versions v JOIN apps a ON a.id=v.app_id WHERE a.created_by=? AND v.status NOT IN ('rejected','superseded'))`).get(userId,userId).n;
const signIn = (req,user) => new Promise((resolve,reject) => req.session.regenerate(err => { if (err) return reject(err); req.session.user = safeUser(user); resolve(); }));
async function scanFile(filePath) {
 const hash = crypto.createHash('sha256');
 await new Promise((resolve,reject)=>{const stream=fs.createReadStream(filePath);stream.on('data',chunk=>hash.update(chunk));stream.on('end',resolve);stream.on('error',reject)});
 const sha256 = hash.digest('hex');
 try {
  const { stdout, stderr } = await execFileAsync(process.env.CLAMSCAN_PATH || 'clamscan', ['--no-summary', filePath], { timeout: 120000, maxBuffer: 1024*1024 });
  const infected = /Infected files:\s*[1-9]/i.test(stdout+' '+stderr) || / FOUND$/m.test(stdout);
  return { sha256, scanner:'ClamAV', status:infected?'infected':'clean', details:(stdout+' '+stderr).trim().slice(0,1000) };
 } catch(err) {
  if(err.code===1) return {sha256,scanner:'ClamAV',status:'infected',details:String(err.stdout||err.stderr||'Threat detected').slice(0,1000)};
  if(err.code==='ENOENT') return {sha256,scanner:'not-installed',status:'not_scanned',details:'ClamAV is not installed. Manual security review is required.'};
  return {sha256,scanner:'ClamAV',status:'scan_error',details:String(err.message||'Scanner error').slice(0,1000)};
 }
}
function recordScan(appId,fileName,result) {
 db.prepare('UPDATE apps SET sha256=?,scan_status=? WHERE id=? AND file_name=?').run(result.sha256,result.status,appId,fileName);
 db.prepare('UPDATE versions SET sha256=?,scan_status=? WHERE file_name=?').run(result.sha256,result.status,fileName);
 db.prepare('INSERT INTO security_scans(app_id,file_name,sha256,scanner,status,details) VALUES(?,?,?,?,?,?)').run(appId||null,fileName,result.sha256,result.scanner,result.status,result.details);
}


app.get('/api/health', (_req,res)=>res.json({ok:true,service:'Elsa Software API'}));
const featureCatalogue = JSON.parse(fs.readFileSync(path.join(ROOT,'data','features.json'),'utf8'));
db.exec(`CREATE TABLE IF NOT EXISTS product_features (id INTEGER PRIMARY KEY, category TEXT NOT NULL, name TEXT NOT NULL, area TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Planned', priority TEXT NOT NULL DEFAULT 'Normal', owner TEXT DEFAULT '', notes TEXT DEFAULT '', updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`);
const featureCount = db.prepare('SELECT COUNT(*) n FROM product_features').get().n;
{ const seed = db.prepare('INSERT OR IGNORE INTO product_features(id,category,name,area,status) VALUES(?,?,?,?,?)'); const tx = db.transaction(rows => rows.forEach(f => seed.run(f.id,f.category,f.name,f.area,f.status || 'Planned'))); tx(featureCatalogue); }
app.get('/api/features',(req,res)=>{
 const q=String(req.query.q||'').trim().toLowerCase(),category=String(req.query.category||'').trim(),status=String(req.query.status||'').trim();
 const all=db.prepare('SELECT * FROM product_features ORDER BY id').all();
 const features=all.filter(f=>(!q||`${f.name} ${f.category} ${f.area}`.toLowerCase().includes(q))&&(!category||f.category===category)&&(!status||f.status===status));
 const summary=db.prepare("SELECT COUNT(*) total,SUM(status='Implemented') implemented,SUM(status='In progress') inProgress,SUM(status='Planned') planned FROM product_features").get();
 res.json({total:all.length,matched:features.length,categories:[...new Set(all.map(f=>f.category))].sort(),summary,features:features.slice(0,540)});
});
app.get('/api/admin/features',requireAuth,requireAdmin,(req,res)=>{const q=String(req.query.q||'').trim().toLowerCase(),category=String(req.query.category||'').trim(),status=String(req.query.status||'').trim();const rows=db.prepare('SELECT * FROM product_features ORDER BY id').all().filter(f=>(!q||`${f.name} ${f.category} ${f.area}`.toLowerCase().includes(q))&&(!category||f.category===category)&&(!status||f.status===status));const summary=db.prepare("SELECT COUNT(*) total,SUM(status='Implemented') implemented,SUM(status='In progress') inProgress,SUM(status='Planned') planned FROM product_features").get();res.json({features:rows,summary});});
app.patch('/api/admin/features/:id',requireAuth,requireAdmin,(req,res)=>{const status=String(req.body.status||'');const priority=String(req.body.priority||'Normal');if(!['Planned','In progress','Implemented','Blocked'].includes(status))return res.status(400).json({error:'Invalid feature status.'});if(!['Low','Normal','High','Critical'].includes(priority))return res.status(400).json({error:'Invalid priority.'});const f=db.prepare('SELECT id FROM product_features WHERE id=?').get(req.params.id);if(!f)return res.status(404).json({error:'Feature not found.'});db.prepare('UPDATE product_features SET status=?,priority=?,notes=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(status,priority,String(req.body.notes||'').slice(0,2000),f.id);audit(req,'feature_roadmap_updated','feature',f.id,`${status}; priority=${priority}`);res.json({ok:true,feature:db.prepare('SELECT * FROM product_features WHERE id=?').get(f.id)});});

// Generic persistent workspace for every catalogue capability. Each of the 540
// entries gets scoped records and CRUD operations; domain-specific integrations
// still require their dedicated implementation and acceptance tests.
db.exec(`CREATE TABLE IF NOT EXISTS feature_workspace_records (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 feature_id INTEGER NOT NULL REFERENCES product_features(id) ON DELETE CASCADE,
 owner_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
 title TEXT NOT NULL, payload TEXT NOT NULL DEFAULT '{}',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_feature_workspace ON feature_workspace_records(feature_id,owner_id,updated_at);`);
app.get('/api/workspaces/:featureId',requireAuth,(req,res)=>{
 const feature=db.prepare('SELECT id,name,category,area FROM product_features WHERE id=?').get(Number(req.params.featureId));
 if(!feature)return res.status(404).json({error:'Feature not found.'});
 const rows=db.prepare('SELECT id,title,payload,created_at,updated_at FROM feature_workspace_records WHERE feature_id=? AND owner_id=? ORDER BY updated_at DESC LIMIT 200').all(feature.id,currentUser(req).id).map(r=>({...r,payload:JSON.parse(r.payload||'{}')}));
 res.json({feature,records:rows,limit:200});
});
app.post('/api/workspaces/:featureId/records',requireAuth,(req,res)=>{
 const feature=db.prepare('SELECT id FROM product_features WHERE id=?').get(Number(req.params.featureId));
 if(!feature)return res.status(404).json({error:'Feature not found.'});
 const title=String(req.body.title||'').trim(); if(!title||title.length>160)return res.status(400).json({error:'Title is required (maximum 160 characters).'});
 const payload=req.body.payload&&typeof req.body.payload==='object'&&!Array.isArray(req.body.payload)?JSON.stringify(req.body.payload):'{}';
 if(payload.length>20000)return res.status(413).json({error:'Record data is too large.'});
 const info=db.prepare('INSERT INTO feature_workspace_records(feature_id,owner_id,title,payload) VALUES(?,?,?,?)').run(feature.id,currentUser(req).id,title,payload);
 res.status(201).json({ok:true,id:info.lastInsertRowid});
});
app.patch('/api/workspaces/:featureId/records/:recordId',requireAuth,(req,res)=>{
 const title=String(req.body.title||'').trim();if(!title||title.length>160)return res.status(400).json({error:'Title is required (maximum 160 characters).'});
 const payload=req.body.payload&&typeof req.body.payload==='object'&&!Array.isArray(req.body.payload)?JSON.stringify(req.body.payload):'{}';if(payload.length>20000)return res.status(413).json({error:'Record data is too large.'});
 const info=db.prepare('UPDATE feature_workspace_records SET title=?,payload=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND feature_id=? AND owner_id=?').run(title,payload,Number(req.params.recordId),Number(req.params.featureId),currentUser(req).id);
 if(!info.changes)return res.status(404).json({error:'Workspace record not found.'});res.json({ok:true});
});
app.delete('/api/workspaces/:featureId/records/:recordId',requireAuth,(req,res)=>{
 const info=db.prepare('DELETE FROM feature_workspace_records WHERE id=? AND feature_id=? AND owner_id=?').run(Number(req.params.recordId),Number(req.params.featureId),currentUser(req).id);
 if(!info.changes)return res.status(404).json({error:'Workspace record not found.'});res.json({ok:true});
});

app.get('/api/me', (req,res)=>res.json({user:safeUser(currentUser(req))}));
app.post('/api/auth/register', loginLimit, wrap(async (req,res)=>{
 const {name,email,password}=req.body||{};
 if (typeof name!=='string' || !name.trim() || typeof email!=='string' || !/^\S+@\S+\.\S+$/.test(email) || typeof password!=='string' || password.length<8) return res.status(400).json({error:'Enter your name, a valid email and a password of at least 8 characters.'});
 try { const hash=await bcrypt.hash(password,12); const info=db.prepare('INSERT INTO users(name,email,password_hash) VALUES(?,?,?)').run(name.trim().slice(0,80),email.toLowerCase(),hash); const u=db.prepare('SELECT * FROM users WHERE id=?').get(info.lastInsertRowid); await signIn(req,u); res.status(201).json({user:safeUser(u)}); }
 catch(e){ if(String(e.code).includes('SQLITE_CONSTRAINT')) return res.status(409).json({error:'An account with that email already exists.'}); res.status(500).json({error:'Could not create account.'}); }
}));
app.post('/api/auth/login', loginLimit, wrap(async (req,res)=>{
 const {email,password}=req.body||{};
 if(typeof email!=='string'||typeof password!=='string') return res.status(400).json({error:'Enter your email and password.'});
 const u=db.prepare('SELECT * FROM users WHERE email=?').get(email.toLowerCase());
 if(!u || !(await bcrypt.compare(password,u.password_hash))) return res.status(401).json({error:'Incorrect email or password.'});
 await signIn(req,u); res.json({user:safeUser(u)});
}));
app.post('/api/auth/logout',(req,res)=>req.session.destroy(()=>res.json({ok:true})));

app.get('/api/categories',(req,res)=>{const categories=db.prepare("SELECT category,COUNT(*) count FROM apps WHERE status='published' GROUP BY category ORDER BY category").all();res.json({categories});});
app.get('/api/apps',(req,res)=>{
 const q=(req.query.q||'').trim(), category=(req.query.category||'').trim(), platform=(req.query.platform||'').trim();
 const sort=['popular','newest','rating','name'].includes(req.query.sort)?req.query.sort:'popular';
 const order={popular:'a.downloads DESC',newest:'a.created_at DESC',rating:'rating DESC',name:'a.name COLLATE NOCASE ASC'}[sort];
 const page=Math.max(1,Number.parseInt(req.query.page||'1',10)||1), limit=Math.min(48,Math.max(1,Number.parseInt(req.query.limit||'24',10)||24)), offset=(page-1)*limit;
 let where=" WHERE a.status='published'", params=[];
 if(q){where+=' AND (a.name LIKE ? OR a.developer LIKE ? OR a.description LIKE ?)';const term=`%${q}%`;params.push(term,term,term)}
 if(category){where+=' AND a.category=?';params.push(category)} if(platform){where+=' AND a.platform=?';params.push(platform)}
 const total=db.prepare('SELECT COUNT(*) n FROM apps a'+where).get(...params).n;
 const sql=appSelect+where+` GROUP BY a.id ORDER BY ${order} LIMIT ? OFFSET ?`;
 res.json({apps:db.prepare(sql).all(...params,limit,offset),pagination:{page,limit,total,pages:Math.ceil(total/limit)}});
});
app.get('/api/apps/:slug',(req,res)=>{
 const item=db.prepare(appSelect+" WHERE a.slug=? AND a.status='published' GROUP BY a.id").get(req.params.slug);
 if(!item)return res.status(404).json({error:'Application not found.'});
 db.prepare('UPDATE apps SET views=views+1 WHERE id=?').run(item.id); item.views=(item.views||0)+1;
 const versions=db.prepare('SELECT id,version,file_size,changelog,created_at FROM versions WHERE app_id=? AND status=\'published\' ORDER BY id DESC').all(item.id);
 const reviews=db.prepare('SELECT r.*,u.name user_name FROM reviews r JOIN users u ON u.id=r.user_id WHERE r.app_id=? ORDER BY r.created_at DESC LIMIT 30').all(item.id);
 const favourite=currentUser(req)?!!db.prepare('SELECT 1 FROM favourites WHERE user_id=? AND app_id=?').get(currentUser(req).id,item.id):false;
 res.json({app:item,versions,reviews,favourite});
});
app.post('/api/apps/:id/reviews',requireAuth,(req,res)=>{
 const rating=Number(req.body.rating), body=(req.body.body||'').trim();
 if(!Number.isInteger(rating)||rating<1||rating>5||body.length<3||body.length>1500)return res.status(400).json({error:'Provide a 1–5 star rating and a review of 3–1500 characters.'});
 if(!db.prepare("SELECT id FROM apps WHERE id=? AND status='published'").get(req.params.id))return res.status(404).json({error:'Application not found.'});
 db.prepare('INSERT INTO reviews(app_id,user_id,rating,body) VALUES(?,?,?,?) ON CONFLICT(app_id,user_id) DO UPDATE SET rating=excluded.rating,body=excluded.body,created_at=CURRENT_TIMESTAMP').run(req.params.id,currentUser(req).id,rating,body);
 res.status(201).json({ok:true});
});
app.post('/api/apps/:id/favourite',requireAuth,(req,res)=>{
 const id=Number(req.params.id); if(!db.prepare("SELECT id FROM apps WHERE id=? AND status='published'").get(id))return res.status(404).json({error:'Application not found.'});
 const exists=db.prepare('SELECT 1 FROM favourites WHERE user_id=? AND app_id=?').get(currentUser(req).id,id);
 if(exists)db.prepare('DELETE FROM favourites WHERE user_id=? AND app_id=?').run(currentUser(req).id,id);else db.prepare('INSERT INTO favourites(user_id,app_id) VALUES(?,?)').run(currentUser(req).id,id);
 res.json({favourite:!exists});
});
app.get('/api/me/favourites',requireAuth,(req,res)=>res.json({apps:db.prepare(appSelect+' JOIN favourites f ON f.app_id=a.id WHERE f.user_id=? GROUP BY a.id ORDER BY f.created_at DESC').all(currentUser(req).id)}));

app.get('/api/apps/:id/download',(req,res)=>{
 const item=db.prepare("SELECT * FROM apps WHERE id=? AND status='published'").get(req.params.id); if(!item)return res.status(404).json({error:'Application not found.'});
 if(!passed(item.scan_status))return res.status(423).json({error:'Download is unavailable until the file passes a ClamAV security scan.'});
 const file=path.join(UPLOAD_DIR,path.basename(item.file_name)); if(!fs.existsSync(file))return res.status(404).json({error:'The download file is currently unavailable.'});
 db.prepare('UPDATE apps SET downloads=downloads+1 WHERE id=?').run(item.id); db.prepare('INSERT INTO download_events(app_id,user_id) VALUES(?,?)').run(item.id,currentUser(req)?.id||null);
 res.download(file,item.original_file_name);
});
app.get('/api/versions/:id/download',(req,res)=>{
 const v=db.prepare('SELECT v.*,v.status release_status,a.status FROM versions v JOIN apps a ON a.id=v.app_id WHERE v.id=?').get(req.params.id); if(!v||v.status!=='published')return res.status(404).json({error:'Version not found.'});
 if(v.release_status!=='published')return res.status(404).json({error:'Version not found.'});
 if(!passed(v.scan_status))return res.status(423).json({error:'This release has not passed a security scan.'});
 const file=path.join(UPLOAD_DIR,path.basename(v.file_name)); if(!fs.existsSync(file))return res.status(404).json({error:'Download unavailable.'});
 db.prepare('UPDATE apps SET downloads=downloads+1 WHERE id=(SELECT app_id FROM versions WHERE id=?)').run(v.id); db.prepare('INSERT INTO download_events(app_id,user_id) VALUES(?,?)').run(v.app_id,currentUser(req)?.id||null); res.download(file,v.original_file_name);
});

app.post('/api/developer/apps',requireAuth,uploadLimit,upload.fields([{name:'file',maxCount:1},{name:'icon',maxCount:1}]),wrap(async(req,res)=>{
 const b=req.body, f=req.files?.file?.[0], icon=req.files?.icon?.[0];
 if(!f)return res.status(400).json({error:'Choose an application file.'});
 if(!b.name?.trim()||!b.category?.trim()||!b.description?.trim()||!b.version?.trim()||!b.platform?.trim()) {fs.unlinkSync(f.path);if(icon)fs.unlinkSync(icon.path);return res.status(400).json({error:'Complete all required application details.'});}
 if(icon&&icon.size>ICON_MAX){removeUpload(f.filename);removeUpload(icon.filename);return res.status(400).json({error:'Icon must be 2 MB or smaller.'});}
 if(usedBytes(currentUser(req).id)+f.size>QUOTA){removeUpload(f.filename);removeUpload(icon?.filename);return res.status(413).json({error:'Storage quota exceeded.'});}
 let slug=slugify(b.name)||'app', candidate=slug, n=2;while(db.prepare('SELECT id FROM apps WHERE slug=?').get(candidate))candidate=`${slug}-${n++}`;
 const info=db.prepare(`INSERT INTO apps(name,slug,developer,category,platform,description,version,icon,file_name,original_file_name,file_size,status,created_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(b.name.trim().slice(0,120),candidate,(b.developer||currentUser(req).name).trim().slice(0,120),b.category.trim().slice(0,60),b.platform.trim().slice(0,40),b.description.trim().slice(0,10000),b.version.trim().slice(0,40),icon?`/media/${path.basename(icon.filename)}`:'',path.basename(f.filename),path.basename(f.originalname),f.size,'pending',currentUser(req).id);
 const scan = await scanFile(f.path); recordScan(info.lastInsertRowid,path.basename(f.filename),scan); audit(req,'application_submitted','app',info.lastInsertRowid,`scan=${scan.status}`);
 if (scan.status === 'infected') { removeUpload(f.filename); db.prepare("UPDATE apps SET status='rejected' WHERE id=?").run(info.lastInsertRowid); }
 res.status(201).json({id:info.lastInsertRowid,slug:candidate,status:scan.status==='infected'?'rejected':'pending',scanStatus:scan.status,message:scan.status==='clean'?'Upload scanned clean and submitted for administrator review.':scan.status==='infected'?'A security threat was detected. The submission was rejected.':'Submitted for review; automated scanning is unavailable, so manual security review is required.'});
}));

app.post('/api/apps/:id/report',(req,res)=>{
 const id=Number(req.params.id), reason=String(req.body.reason||'').trim(), details=String(req.body.details||'').trim();
 if(!db.prepare("SELECT id FROM apps WHERE id=? AND status='published'").get(id))return res.status(404).json({error:'Application not found.'});
 if(!['Malware or suspicious behaviour','Copyright or ownership issue','Broken or misleading download','Incorrect information','Other'].includes(reason))return res.status(400).json({error:'Choose a valid report reason.'});
 db.prepare('INSERT INTO app_reports(app_id,user_id,reason,details) VALUES(?,?,?,?)').run(id,currentUser(req)?.id||null,reason,details.slice(0,1500));
 res.status(201).json({ok:true,message:'Thank you. The report has been sent for review.'});
});
app.get('/api/developer/apps',requireAuth,(req,res)=>res.json({apps:db.prepare('SELECT id,name,slug,category,platform,version,status,downloads,views,created_at FROM apps WHERE created_by=? ORDER BY created_at DESC').all(currentUser(req).id)}));
app.post('/api/developer/apps/:id/versions',requireAuth,uploadLimit,upload.single('file'),wrap(async(req,res)=>{
 const item=db.prepare('SELECT * FROM apps WHERE id=? AND created_by=?').get(req.params.id,currentUser(req).id), f=req.file;
 const fail=(code,error)=>{removeUpload(f?.filename);res.status(code).json({error})};
 if(!item)return fail(404,'Your application was not found.');
 if(!f)return fail(400,'Choose a release file.');
 const version=String(req.body?.version||'').trim();
 if(!version||version.length>40)return fail(400,'Enter a valid version number.');
 if(usedBytes(currentUser(req).id)+f.size>QUOTA)return fail(413,'Storage quota exceeded.');
 const scan=await scanFile(f.path), status=scan.status==='infected'?'rejected':'pending';
 db.prepare('INSERT INTO versions(app_id,version,file_name,original_file_name,file_size,changelog,status) VALUES(?,?,?,?,?,?,?)').run(item.id,version,f.filename,path.basename(f.originalname),f.size,String(req.body.changelog||'').slice(0,3000),status);
 recordScan(item.id,f.filename,scan); if(status==='rejected')removeUpload(f.filename); audit(req,'release_submitted','app',item.id,`version=${version}; scan=${scan.status}`);
 res.status(201).json({ok:true,scanStatus:scan.status,message:status==='rejected'?'A threat was detected. The release was rejected.':'Release submitted for review. The current version stays live.'});
}));
app.get('/api/admin/versions',requireAuth,requireAdmin,(_req,res)=>res.json({versions:db.prepare("SELECT v.id,v.version,v.scan_status,a.name app_name FROM versions v JOIN apps a ON a.id=v.app_id WHERE v.status='pending' ORDER BY v.id").all()}));
app.post('/api/admin/versions/:id/scan',requireAuth,requireAdmin,wrap(async(req,res)=>{
 const v=db.prepare('SELECT * FROM versions WHERE id=?').get(req.params.id); if(!v)return res.status(404).json({error:'Release not found.'});
 const file=path.join(UPLOAD_DIR,path.basename(v.file_name)); if(!fs.existsSync(file))return res.status(404).json({error:'Stored upload is missing.'});
 const result=await scanFile(file); recordScan(v.app_id,v.file_name,result); audit(req,'security_scan','version',v.id,result.status);
 res.json({scanStatus:result.status});
}));
app.patch('/api/admin/versions/:id',requireAuth,requireAdmin,(req,res)=>{
 const status=req.body?.status; if(!['published','rejected'].includes(status))return res.status(400).json({error:'Invalid status.'});
 const v=db.prepare("SELECT * FROM versions WHERE id=? AND status='pending'").get(req.params.id); if(!v)return res.status(404).json({error:'Pending release not found.'});
 if(status==='published'&&!passed(v.scan_status))return res.status(423).json({error:'Release must pass ClamAV scanning first.'});
 db.transaction(()=>{
  db.prepare('UPDATE versions SET status=? WHERE id=?').run(status,v.id);
  if(status!=='published')return;
  const a=db.prepare('SELECT * FROM apps WHERE id=?').get(v.app_id);
  // Keep the outgoing release in the history.
  if(!db.prepare('SELECT 1 FROM versions WHERE app_id=? AND file_name=?').get(a.id,a.file_name))
   db.prepare("INSERT INTO versions(app_id,version,file_name,original_file_name,file_size,status,scan_status,sha256) VALUES(?,?,?,?,?,'published',?,?)").run(a.id,a.version,a.file_name,a.original_file_name,a.file_size,a.scan_status,a.sha256);
  db.prepare("UPDATE apps SET version=?,file_name=?,original_file_name=?,file_size=?,sha256=?,scan_status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").run(v.version,v.file_name,v.original_file_name,v.file_size,v.sha256,v.scan_status,a.id);
  for (const old of db.prepare("SELECT id,file_name FROM versions WHERE app_id=? AND status='pending' AND id<?").all(a.id,v.id)) { db.prepare("UPDATE versions SET status='superseded' WHERE id=?").run(old.id); removeUpload(old.file_name); }
 })();
 if(status==='rejected')removeUpload(v.file_name);
 audit(req,'release_status_changed','version',v.id,status); res.json({ok:true});
});
app.get('/api/admin/summary',requireAuth,requireAdmin,(_req,res)=>res.json({users:db.prepare('SELECT COUNT(*) n FROM users').get().n,apps:db.prepare('SELECT COUNT(*) n FROM apps').get().n,pending:db.prepare("SELECT COUNT(*) n FROM apps WHERE status='pending'").get().n,downloads:db.prepare('SELECT COUNT(*) n FROM download_events').get().n}));
// Admin-only portable backup: SQLite snapshot plus uploaded application files.
app.get('/api/admin/backup',requireAuth,requireAdmin,wrap(async(req,res)=>{
 const tempDb=path.join(require('os').tmpdir(),`elsa-backup-${Date.now()}-${crypto.randomBytes(5).toString('hex')}.sqlite`);
 try{await db.backup(tempDb);audit(req,'backup_downloaded','system',null,'database and uploads archive');res.setHeader('Content-Type','application/zip');res.setHeader('Content-Disposition',`attachment; filename=elsa-software-backup-${new Date().toISOString().slice(0,10)}.zip`);const archive=archiver('zip',{zlib:{level:6}});archive.on('error',err=>{if(!res.headersSent)res.status(500);res.end();});res.on('close',()=>{fs.rm(tempDb,{force:true},()=>{});});archive.pipe(res);archive.file(tempDb,{name:'elsa.sqlite'});archive.directory(UPLOAD_DIR,'uploads',entry=>entry.name==='.gitkeep'?false:entry);archive.append(JSON.stringify({createdAt:new Date().toISOString(),application:'Elsa Software',format:1},null,2),{name:'backup-manifest.json'});await archive.finalize();}catch(err){fs.rm(tempDb,{force:true},()=>{});if(!res.headersSent)res.status(500).json({error:'Backup could not be generated.'});}
}));
app.get('/api/admin/apps',requireAuth,requireAdmin,(_req,res)=>res.json({apps:db.prepare('SELECT * FROM apps ORDER BY created_at DESC').all()}));
app.get('/api/admin/analytics',requireAuth,requireAdmin,(_req,res)=>res.json({topApps:db.prepare("SELECT name,downloads,views FROM apps WHERE status='published' ORDER BY downloads DESC LIMIT 10").all(),daily:db.prepare("SELECT date(created_at) day,COUNT(*) downloads FROM download_events WHERE created_at>=date('now','-13 days') GROUP BY date(created_at) ORDER BY day").all(),reports:db.prepare("SELECT r.*,a.name app_name,u.name user_name FROM app_reports r JOIN apps a ON a.id=r.app_id LEFT JOIN users u ON u.id=r.user_id WHERE r.status='open' ORDER BY r.created_at DESC LIMIT 100").all()}));
app.patch('/api/admin/reports/:id',requireAuth,requireAdmin,(req,res)=>{const status=req.body.status;if(!['open','reviewed','dismissed'].includes(status))return res.status(400).json({error:'Invalid report status.'});const info=db.prepare('UPDATE app_reports SET status=? WHERE id=?').run(status,req.params.id);if(!info.changes)return res.status(404).json({error:'Report not found.'});res.json({ok:true});});
app.patch('/api/admin/apps/:id',requireAuth,requireAdmin,(req,res)=>{
 const status=req.body.status; if(!['published','rejected','pending'].includes(status))return res.status(400).json({error:'Invalid status.'});
 const existing=db.prepare('SELECT scan_status FROM apps WHERE id=?').get(req.params.id); if(!existing)return res.status(404).json({error:'Application not found.'}); if(status==='published'&&!passed(existing.scan_status))return res.status(423).json({error:'Cannot publish: file must pass ClamAV scanning first.'});
 const info=db.prepare('UPDATE apps SET status=?,featured=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(status,req.body.featured?1:0,req.params.id); audit(req,'application_status_changed','app',Number(req.params.id),status); if(!info.changes)return res.status(404).json({error:'Application not found.'});res.json({ok:true});
});
app.delete('/api/admin/apps/:id',requireAuth,requireAdmin,(req,res)=>{
 const item=db.prepare('SELECT file_name,icon FROM apps WHERE id=?').get(req.params.id);if(!item)return res.status(404).json({error:'Application not found.'});
 const files=[item.file_name,item.icon&&path.basename(item.icon),...db.prepare('SELECT file_name FROM versions WHERE app_id=?').all(req.params.id).map(v=>v.file_name)];
 db.prepare('DELETE FROM apps WHERE id=?').run(req.params.id);audit(req,'application_deleted','app',Number(req.params.id));files.forEach(removeUpload);res.json({ok:true});
});
for (const [kind,table] of [['apps','apps'],['versions','versions']]) {
 app.get(`/api/admin/${kind}/:id/file`,requireAuth,requireAdmin,(req,res)=>{
  const row=db.prepare(`SELECT * FROM ${table} WHERE id=?`).get(req.params.id), file=row&&path.join(UPLOAD_DIR,path.basename(row.file_name));
  if(!row||!fs.existsSync(file))return res.status(404).json({error:'File not found.'});
  if(row.scan_status==='infected')return res.status(423).json({error:'Infected files cannot be downloaded.'});
  audit(req,'admin_file_download',kind,row.id); res.download(file,row.original_file_name);
 });
 app.post(`/api/admin/${kind}/:id/manual-review`,requireAuth,requireAdmin,(req,res)=>{
  const note=String(req.body?.note||'').trim(); if(note.length<10)return res.status(400).json({error:'Describe how you checked the file (10+ characters).'});
  const row=db.prepare(`SELECT * FROM ${table} WHERE id=?`).get(req.params.id); if(!row)return res.status(404).json({error:'Not found.'});
  if(!['not_scanned','scan_error'].includes(row.scan_status))return res.status(409).json({error:'Manual review is only for files that could not be scanned.'});
  for (const t of ['apps','versions']) db.prepare(`UPDATE ${t} SET scan_status='manual' WHERE file_name=?`).run(row.file_name);
  audit(req,'manual_review',kind,row.id,note); res.json({ok:true});
 });
}
app.post('/api/auth/password',requireAuth,loginLimit,wrap(async(req,res)=>{
 const {current,next:password}=req.body||{}, u=db.prepare('SELECT * FROM users WHERE id=?').get(currentUser(req).id);
 const min=u.role==='admin'?12:8;
 if(typeof current!=='string'||typeof password!=='string'||password.length<min||password===DEFAULT_PASSWORD)return res.status(400).json({error:`New password needs ${min}+ characters.`});
 if(!(await bcrypt.compare(current,u.password_hash)))return res.status(401).json({error:'Current password is incorrect.'});
 db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(await bcrypt.hash(password,12),u.id);
 db.prepare("DELETE FROM session_store WHERE json_extract(sess,'$.user.id')=?").run(u.id);
 await signIn(req,u); res.json({ok:true});
}));
app.get('/api/admin/users',requireAuth,requireAdmin,(_req,res)=>res.json({users:db.prepare('SELECT id,name,email,role,created_at FROM users ORDER BY created_at DESC LIMIT 500').all()}));

app.get('/api/developer/analytics',requireAuth,(req,res)=>{const id=currentUser(req).id;res.json({apps:db.prepare('SELECT COUNT(*) n FROM apps WHERE created_by=?').get(id).n,downloads:db.prepare('SELECT COALESCE(SUM(downloads),0) n FROM apps WHERE created_by=?').get(id).n,views:db.prepare('SELECT COALESCE(SUM(views),0) n FROM apps WHERE created_by=?').get(id).n,byApp:db.prepare('SELECT name,downloads,views,status,scan_status FROM apps WHERE created_by=? ORDER BY downloads DESC').all(id)});});
app.get('/api/admin/security',requireAuth,requireAdmin,(_req,res)=>res.json({scans:db.prepare('SELECT s.*,a.name app_name FROM security_scans s LEFT JOIN apps a ON a.id=s.app_id ORDER BY s.id DESC LIMIT 100').all(),summary:{clean:db.prepare("SELECT COUNT(*) n FROM security_scans WHERE status='clean'").get().n,infected:db.prepare("SELECT COUNT(*) n FROM security_scans WHERE status='infected'").get().n,unscanned:db.prepare("SELECT COUNT(*) n FROM security_scans WHERE status!='clean' AND status!='infected'").get().n}}));
app.post('/api/admin/apps/:id/scan',requireAuth,requireAdmin,wrap(async(req,res)=>{const item=db.prepare('SELECT id,file_name FROM apps WHERE id=?').get(req.params.id);if(!item)return res.status(404).json({error:'Application not found.'});const file=path.join(UPLOAD_DIR,path.basename(item.file_name));if(!fs.existsSync(file))return res.status(404).json({error:'Stored upload is missing.'});const result=await scanFile(file);recordScan(item.id,path.basename(item.file_name),result);audit(req,'security_scan','app',item.id,result.status);res.json({scanStatus:result.status,scanner:result.scanner,sha256:result.sha256,details:result.details});}));
app.get('/api/admin/audit',requireAuth,requireAdmin,(_req,res)=>res.json({events:db.prepare('SELECT l.*,u.name actor_name FROM audit_log l LEFT JOIN users u ON u.id=l.actor_id ORDER BY l.id DESC LIMIT 200').all()}));
app.get('/api/admin/health',requireAuth,requireAdmin,(_req,res)=>res.json({database:'connected',uploadsWritable:fs.accessSync(UPLOAD_DIR,fs.constants.W_OK)===undefined,clamavConfigured:!!process.env.CLAMSCAN_PATH||process.env.CLAMAV_INSTALLED==='1',node:process.version,uptimeSeconds:Math.round(process.uptime())}));
app.get('/media/:name',(req,res)=>{const name=path.basename(req.params.name);if(name!==req.params.name||!/^[-a-zA-Z0-9_.]+\.(png|jpe?g|webp)$/i.test(name))return res.sendStatus(404);const file=path.join(UPLOAD_DIR,name);if(!fs.existsSync(file))return res.sendStatus(404);res.setHeader('X-Content-Type-Options','nosniff');res.sendFile(file)});
app.use((err,req,res,next)=>{if(err instanceof multer.MulterError)return res.status(400).json({error:err.code==='LIMIT_FILE_SIZE'?'File exceeds the 1 GB limit.':err.message});if(err)return res.status(400).json({error:err.message||'Request failed.'});next()});
app.get('*',(req,res)=>res.sendFile(path.join(ROOT,'public','index.html')));
app.listen(PORT,()=>console.log(`Elsa Software running at http://localhost:${PORT}`));

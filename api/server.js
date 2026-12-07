import express from 'express';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import nodemailer from 'nodemailer';
import pg from 'pg';

const { Pool } = pg;
const app = express();
const PORT = process.env.PORT || 10000;
const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const OWNER_EMAIL = 'tasib945537@gmail.com';
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false });
const required = ['DATABASE_URL','JWT_SECRET','SETUP_SECRET','SMTP_HOST','SMTP_PORT','SMTP_USER','SMTP_PASS','SMTP_FROM'];
for (const key of required) if (!process.env[key]) console.warn('Missing environment variable:', key);
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
const allowedOrigins = new Set(['https://mahim-fashion.onrender.com','capacitor://localhost','http://localhost','https://localhost']);
app.use((await import('cors')).default({origin(origin,callback){if(!origin||allowedOrigins.has(origin))return callback(null,true);callback(new Error('Origin not allowed'))},credentials:true,methods:['GET','POST','PUT','OPTIONS'],allowedHeaders:['Content-Type','Authorization']}));
app.use(express.json({ limit: '12mb' }));
app.use(cookieParser());
app.use('/api/auth', rateLimit({ windowMs: 15*60*1000, limit: 30, skipSuccessfulRequests: true, standardHeaders: true, legacyHeaders: false, message:{error:'অনেকবার চেষ্টা হয়েছে। কিছুক্ষণ অপেক্ষা করে আবার চেষ্টা করো।'} }));
app.use('/api/auth/forgot', rateLimit({ windowMs: 15*60*1000, limit: 3, standardHeaders: true, legacyHeaders: false, message:{error:'১৫ মিনিটে সর্বোচ্চ ৩ বার OTP চাওয়া যাবে। পরে আবার চেষ্টা করো।'} }));
app.use('/api', rateLimit({ windowMs: 60*1000, limit: 90, standardHeaders: true, legacyHeaders: false }));
app.get('/', (_req,res)=>res.sendFile(path.join(ROOT_DIR,'index.html')));
app.get('/admin.html', (_req,res)=>res.sendFile(path.join(ROOT_DIR,'admin.html')));
app.get('/setup.html', (_req,res)=>res.sendFile(path.join(ROOT_DIR,'setup.html')));
app.get('/manifest.webmanifest', (_req,res)=>res.sendFile(path.join(ROOT_DIR,'manifest.webmanifest')));
app.get('/sw.js', (_req,res)=>res.sendFile(path.join(ROOT_DIR,'sw.js')));
app.get('/icon.svg', (_req,res)=>res.sendFile(path.join(ROOT_DIR,'icon.svg')));

const q = (sql, args=[]) => pool.query(sql,args);
const hash = value => crypto.createHash('sha256').update(value).digest('hex');
const randomToken = (bytes=32) => crypto.randomBytes(bytes).toString('base64url');
const transporter = () => nodemailer.createTransport({
  host: process.env.SMTP_HOST, port: Number(process.env.SMTP_PORT),
  secure: Number(process.env.SMTP_PORT) === 465,
  auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
});
async function init() {
  await q(`CREATE TABLE IF NOT EXISTS app_settings (key text PRIMARY KEY, value text NOT NULL)`);
  await q(`CREATE TABLE IF NOT EXISTS otp_codes (id bigserial PRIMARY KEY, code_hash text NOT NULL, expires_at timestamptz NOT NULL, attempts int NOT NULL DEFAULT 0, consumed boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now())`);
  await q(`CREATE TABLE IF NOT EXISTS pairing_codes (id bigserial PRIMARY KEY, code_hash text NOT NULL, expires_at timestamptz NOT NULL, consumed boolean NOT NULL DEFAULT false)`);
  await q(`CREATE TABLE IF NOT EXISTS devices (id bigserial PRIMARY KEY, token_hash text UNIQUE NOT NULL, label text NOT NULL DEFAULT 'Android device', created_at timestamptz NOT NULL DEFAULT now(), revoked boolean NOT NULL DEFAULT false)`);
  await q(`CREATE TABLE IF NOT EXISTS shop_data (id int PRIMARY KEY DEFAULT 1 CHECK (id=1), payload jsonb NOT NULL DEFAULT '{}'::jsonb, revision bigint NOT NULL DEFAULT 0, updated_at timestamptz NOT NULL DEFAULT now())`);
  await q(`INSERT INTO shop_data(id,payload) VALUES(1,'{}'::jsonb) ON CONFLICT(id) DO NOTHING`);
}
function issueSession(res) {
  const token = jwt.sign({ role:'owner' }, process.env.JWT_SECRET, { expiresIn:'7d' });
  res.cookie('mf_session', token, { httpOnly:true, secure:true, sameSite:'lax', maxAge:7*24*60*60*1000, path:'/' });
}
function auth(req,res,next) {
  try {
    const token = req.cookies.mf_session || (req.headers.authorization||'').replace(/^Bearer /,'');
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    if (decoded.role !== 'owner') throw new Error('bad role');
    req.auth = decoded; next();
  } catch { res.status(401).json({ error:'Unauthorized' }); }
}
async function deviceAuth(req,res,next) {
  try {
    const token=(req.headers.authorization||'').replace(/^Bearer /,'');
    if(!token) return res.status(401).json({error:'Device not paired'});
    const r=await q('SELECT id FROM devices WHERE token_hash=$1 AND revoked=false',[hash(token)]);
    if(!r.rowCount) return res.status(401).json({error:'Device not paired'});
    req.deviceId=r.rows[0].id; next();
  } catch (e) { next(e); }
}
app.get('/api/health', (_req,res)=>res.json({ok:true,service:'MAHIM FESHON API',smtpConfigured:!!(process.env.SMTP_HOST&&process.env.SMTP_USER&&process.env.SMTP_PASS&&process.env.SMTP_FROM)}));
app.post('/api/setup', async (req,res)=>{
  const { setupSecret, password }=req.body||{};
  if(!process.env.SETUP_SECRET || setupSecret!==process.env.SETUP_SECRET) return res.status(403).json({error:'Setup not authorized'});
  if(typeof password!=='string' || password.length<12) return res.status(400).json({error:'Password must be at least 12 characters'});
  const result=await q("INSERT INTO app_settings(key,value) VALUES('owner_password_hash',$1) ON CONFLICT(key) DO NOTHING",[await bcrypt.hash(password,12)]);
  if(!result.rowCount) return res.status(409).json({error:'Owner account already initialized'});
  res.json({ok:true});
});
app.post('/api/auth/login', async (req,res)=>{
  const {password}=req.body||{};
  const r=await q("SELECT value FROM app_settings WHERE key='owner_password_hash'");
  if(!r.rowCount || typeof password!=='string' || !(await bcrypt.compare(password,r.rows[0].value))) return res.status(401).json({error:'Invalid password'});
  issueSession(res); res.json({ok:true});
});
app.post('/api/auth/admin-verify', async (req,res)=>{
  const {password}=req.body||{};
  const r=await q("SELECT value FROM app_settings WHERE key='owner_password_hash'");
  if(!r.rowCount || typeof password!=='string' || !(await bcrypt.compare(password,r.rows[0].value))) return res.status(401).json({error:'ভুল Admin password'});
  const adminToken=jwt.sign({role:'admin'},process.env.JWT_SECRET,{expiresIn:'1h'});
  res.json({ok:true,adminToken,expiresInSeconds:3600});
});
app.post('/api/auth/logout', (_req,res)=>{res.clearCookie('mf_session',{httpOnly:true,secure:true,sameSite:'lax',path:'/'});res.json({ok:true});});
app.get('/api/auth/me', auth, (_req,res)=>res.json({ok:true,email:OWNER_EMAIL}));
app.post('/api/auth/forgot', async (_req,res)=>{
  const owner=await q("SELECT 1 FROM app_settings WHERE key='owner_password_hash'");
  if(!owner.rowCount) return res.status(409).json({error:'Owner account is not set up yet. Complete the one-time setup first.'});
  if(!process.env.SMTP_HOST||!process.env.SMTP_USER||!process.env.SMTP_PASS||!process.env.SMTP_FROM) return res.status(503).json({error:'OTP email is not configured yet. Add SMTP_HOST, SMTP_USER, SMTP_PASS and SMTP_FROM in Render Environment.'});
  const mailer=transporter();
  try { await mailer.verify(); } catch(e) { console.error('SMTP verification failed:',e.message); return res.status(503).json({error:'SMTP connection failed. Check Render SMTP settings.'}); }
  const code=String(crypto.randomInt(100000,1000000));
  await q('UPDATE otp_codes SET consumed=true WHERE consumed=false');
  const inserted=await q('INSERT INTO otp_codes(code_hash,expires_at) VALUES($1,now()+interval \'5 minutes\') RETURNING id',[hash(code)]);
  try {
    await mailer.sendMail({from:process.env.SMTP_FROM,to:OWNER_EMAIL,subject:'MAHIM FESHON password reset code',text:`Your one-time password reset code is ${code}. It expires in 5 minutes and can be used once. If you did not request this, ignore this email.`});
    res.json({ok:true,message:'OTP sent to the registered owner email. It expires in 5 minutes.'});
  } catch (e) { await q('UPDATE otp_codes SET consumed=true WHERE id=$1',[inserted.rows[0].id]); console.error('OTP email delivery failed:',e.message); res.status(503).json({error:'OTP email could not be delivered. Check SMTP credentials and sender address.'}); }
});
app.post('/api/auth/reset', async (req,res)=>{
  const {code,newPassword}=req.body||{};
  if(typeof code!=='string'||!/^\d{6}$/.test(code)||typeof newPassword!=='string'||newPassword.length<12) return res.status(400).json({error:'Enter the 6-digit code and a password of at least 12 characters'});
  const r=await q('SELECT id,code_hash,attempts FROM otp_codes WHERE consumed=false AND expires_at>now() ORDER BY id DESC LIMIT 1');
  if(!r.rowCount) return res.status(400).json({error:'Code expired or unavailable'});
  if(r.rows[0].attempts>=5){await q('UPDATE otp_codes SET consumed=true WHERE id=$1',[r.rows[0].id]);return res.status(429).json({error:'Too many attempts'});}
  if(hash(code)!==r.rows[0].code_hash){await q('UPDATE otp_codes SET attempts=attempts+1 WHERE id=$1',[r.rows[0].id]);return res.status(400).json({error:'Incorrect code'});}
  const client=await pool.connect();
  try {
    await client.query('BEGIN');
    const changed=await client.query("UPDATE app_settings SET value=$1 WHERE key='owner_password_hash'",[await bcrypt.hash(newPassword,12)]);
    if(!changed.rowCount) throw new Error('Owner account is not set up');
    await client.query('UPDATE otp_codes SET consumed=true WHERE id=$1',[r.rows[0].id]);
    await client.query('UPDATE devices SET revoked=true');
    await client.query('COMMIT');
  } catch(e){await client.query('ROLLBACK');throw e;}
  finally {client.release();}
  res.clearCookie('mf_session',{httpOnly:true,secure:true,sameSite:'lax',path:'/'});
  res.json({ok:true,message:'Password reset complete. Pair your devices again.'});
});
app.post('/api/pair/code', auth, async (_req,res)=>{
  const code=String(crypto.randomInt(10000000,100000000));
  await q('UPDATE pairing_codes SET consumed=true WHERE consumed=false');
  await q('INSERT INTO pairing_codes(code_hash,expires_at) VALUES($1,now()+interval \'5 minutes\')',[hash(code)]);
  res.json({code,expiresInSeconds:300});
});
app.post('/api/pair/redeem', async (req,res)=>{
  const {code,label='Android device'}=req.body||{};
  if(typeof code!=='string'||!/^\d{8}$/.test(code)) return res.status(400).json({error:'Invalid pairing code'});
  const client=await pool.connect();
  const token=randomToken(32);
  try {
    await client.query('BEGIN');
    const r=await client.query('UPDATE pairing_codes SET consumed=true WHERE id=(SELECT id FROM pairing_codes WHERE code_hash=$1 AND consumed=false AND expires_at>now() ORDER BY id DESC LIMIT 1) AND consumed=false RETURNING id',[hash(code)]);
    if(!r.rowCount){await client.query('ROLLBACK');return res.status(400).json({error:'Pairing code expired or already used'});}
    await client.query('INSERT INTO devices(token_hash,label) VALUES($1,$2)',[hash(token),String(label).slice(0,80)]);
    await client.query('COMMIT');
    res.json({token});
  } catch(e){await client.query('ROLLBACK');throw e;}
  finally{client.release();}
});
app.get('/api/devices',auth,async (_req,res)=>{const r=await q('SELECT id,label,created_at,revoked FROM devices ORDER BY id DESC');res.json(r.rows);});
app.post('/api/devices/:id/revoke',auth,async(req,res)=>{await q('UPDATE devices SET revoked=true WHERE id=$1',[req.params.id]);res.json({ok:true});});
async function readShop(res){const r=await q('SELECT payload,revision,updated_at FROM shop_data WHERE id=1');res.json(r.rows[0]);}
app.get('/api/sync',auth,(_req,res)=>readShop(res));
async function writeShop(req,res){
  const payload=req.body?.payload,expected=req.body?.expectedRevision;
  if(!payload||typeof payload!=='object'||Array.isArray(payload)||!Array.isArray(payload.products)||!Array.isArray(payload.transactions))return res.status(400).json({error:'Invalid shop data payload'});
  if(expected!==undefined&&(!Number.isSafeInteger(Number(expected))||Number(expected)<0))return res.status(400).json({error:'Invalid expected revision'});
  const args=[JSON.stringify(payload)];let sql='UPDATE shop_data SET payload=$1::jsonb,revision=revision+1,updated_at=now() WHERE id=1';
  if(expected!==undefined){args.push(Number(expected));sql+=' AND revision=$2'}sql+=' RETURNING payload,revision,updated_at';
  const r=await q(sql,args);if(!r.rowCount){const current=await q('SELECT revision FROM shop_data WHERE id=1');return res.status(409).json({error:'Server data changed since this device last synced. Download or compare before uploading.',revision:Number(current.rows[0]?.revision||0)})}res.json(r.rows[0]);
}
app.put('/api/sync',auth,writeShop);
app.get('/api/device/sync',deviceAuth,(_req,res)=>readShop(res));
app.put('/api/device/sync',deviceAuth,writeShop);
app.get('/api',(_req,res)=>res.json({service:'MAHIM FESHON API',health:'/api/health'}));
app.use((err,_req,res,_next)=>{console.error(err);res.status(500).json({error:'Server error'});});
init().then(()=>app.listen(PORT,()=>console.log('MAHIM API listening on',PORT))).catch(e=>{console.error('Database initialization failed',e);process.exit(1);});

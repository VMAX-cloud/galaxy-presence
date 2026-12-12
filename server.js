// Galaxy presence server - lets Galaxy Client users see the Galaxy logo on each
// other's nametags. No database, no dependencies: Node.js 18+ only.
//
//   POST /v1/auth          {username, serverId}       -> {token, uuid}   (premium, Mojang-verified)
//   POST /v1/auth-offline  {username}                 -> {token, uuid}   (cracked / non-premium accounts)
//   POST /v1/heartbeat     {token, plus}              -> {ok}
//   POST /v1/online        {token, plus, uuids:[...], names:[...]}
//                          -> {online:[uuids], plus:[uuids], onlineNames:[names], plusNames:[names]}
//   GET  /              health check                  -> {ok, online}
//
// #22 client password (owner control panel):
//   POST /v1/unlock        {version, password}        -> 200 {ok:true} | 401 wrong | 429 too many tries
//   GET  /admin            the owner's control panel (web page)
//   POST /admin/api/status {}                         (header X-Admin-Key) -> {versions, persistent}
//   POST /admin/api/password {version, password}      (header X-Admin-Key) -> {ok, persisted}
//
// Settings (Render -> your service -> Environment):
//   ADMIN_KEY        your secret key for the control panel (required for the panel to work)
//   RENDER_API_KEY   a Render API key, so a changed password is saved for good (otherwise it
//                    goes back to the old one when the free server restarts)
//   PASS_1_21_11     written by the panel itself - the hashed password for 1.21.11
//                    (if it is missing, the password is 242424)
//
// Premium sign-ins are verified with Mojang (the same joinServer/hasJoined check
// every online-mode Minecraft server does). Cracked accounts can't be verified, so
// they sign in by name only and can only ever claim that name's offline UUID.
// Everything is kept in memory: if the server restarts, clients just sign in again.

'use strict';
const http = require('http');
const crypto = require('crypto');

const PORT = Number(process.env.PORT) || 8080;
const ONLINE_WINDOW_MS = 150 * 1000;      // "online" = heartbeat within 2.5 min
const TOKEN_IDLE_MS = 15 * 60 * 1000;     // forget silent sessions after 15 min
const MAX_BODY = 64 * 1024;
const MAX_LOOKUP = 500;
const TEST_MODE = process.env.INSECURE_TEST_MODE === '1'; // local testing only, never on a real host

const sessions = new Map(); // token -> {uuid, offline, name, plus, verified, lastSeen}
const byUuid = new Map();   // dashed uuid (premium or offline) -> token
const byName = new Map();   // lower-case name -> token

function dashed(hex) {
  const h = String(hex).replace(/-/g, '').toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(h)) return null;
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

// Same as Java UUID.nameUUIDFromBytes("OfflinePlayer:" + name) - the UUID a player
// gets on offline-mode (cracked) servers.
function offlineUuid(name) {
  const md5 = crypto.createHash('md5').update('OfflinePlayer:' + name, 'utf8').digest();
  md5[6] = (md5[6] & 0x0f) | 0x30;
  md5[8] = (md5[8] & 0x3f) | 0x80;
  return dashed(md5.toString('hex'));
}

// --- tiny rate limiter -------------------------------------------------------
const buckets = new Map();
function limited(key, max, perMs) {
  const now = Date.now();
  let b = buckets.get(key);
  if (!b || now - b.start > perMs) { b = { start: now, n: 0 }; buckets.set(key, b); }
  b.n++;
  return b.n > max;
}

function clientIp(req) {
  const xf = req.headers['x-forwarded-for'];
  return (xf ? String(xf).split(',')[0] : req.socket.remoteAddress || '').trim();
}

function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(body);
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) { reject(new Error('too big')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); }
      catch (e) { reject(e); }
    });
    req.on('error', reject);
  });
}

function session(token) {
  if (typeof token !== 'string') return null;
  const s = sessions.get(token);
  if (!s) return null;
  s.lastSeen = Date.now();
  return s;
}

function register(uuid, name, verified) {
  const offline = offlineUuid(name);
  for (const key of [uuid, offline]) {
    const old = byUuid.get(key);
    if (old) dropSession(old);
  }
  const oldN = byName.get(name.toLowerCase());
  if (oldN) dropSession(oldN);
  const token = crypto.randomBytes(24).toString('base64url');
  sessions.set(token, { uuid, offline, name, plus: false, verified, lastSeen: Date.now() });
  byUuid.set(uuid, token);
  byUuid.set(offline, token);
  byName.set(name.toLowerCase(), token);
  return { token, uuid };
}

function dropSession(t) {
  const s = sessions.get(t);
  if (!s) return;
  sessions.delete(t);
  if (byUuid.get(s.uuid) === t) byUuid.delete(s.uuid);
  if (byUuid.get(s.offline) === t) byUuid.delete(s.offline);
  if (byName.get(s.name.toLowerCase()) === t) byName.delete(s.name.toLowerCase());
}

function isOnline(token) {
  const s = token && sessions.get(token);
  return !!s && Date.now() - s.lastSeen < ONLINE_WINDOW_MS;
}

async function verifyWithMojang(username, serverId) {
  if (TEST_MODE) {
    return { id: crypto.createHash('md5').update('test:' + username).digest('hex'), name: username };
  }
  const url = 'https://sessionserver.mojang.com/session/minecraft/hasJoined?username='
    + encodeURIComponent(username) + '&serverId=' + encodeURIComponent(serverId);
  const r = await fetch(url, { signal: AbortSignal.timeout(10000) });
  if (r.status !== 200) return null;
  return r.json();
}

// --- #22 client password -----------------------------------------------------
const DEFAULT_PASSWORD = '242424';
const VERSIONS = ['1.21.11'];
const ADMIN_KEY = process.env.ADMIN_KEY || '';
const RENDER_API_KEY = process.env.RENDER_API_KEY || '';
const RENDER_SERVICE_ID = process.env.RENDER_SERVICE_ID || '';
const passwords = new Map(); // version -> 'scrypt$salt$hash'
const changedAt = new Map();

function envKey(version) { return 'PASS_' + version.replace(/[^0-9A-Za-z]/g, '_'); }

function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const h = crypto.scryptSync(String(pw), salt, 32);
  return 'scrypt$' + salt.toString('hex') + '$' + h.toString('hex');
}

function checkPassword(pw, stored) {
  const parts = String(stored).split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const want = Buffer.from(parts[2], 'hex');
  const got = crypto.scryptSync(String(pw), Buffer.from(parts[1], 'hex'), want.length);
  return want.length === got.length && crypto.timingSafeEqual(want, got);
}

function storedFor(version) {
  if (!passwords.has(version)) {
    const env = process.env[envKey(version)];
    passwords.set(version, env && env.startsWith('scrypt$') ? env : hashPassword(DEFAULT_PASSWORD));
  }
  return passwords.get(version);
}

// wrong tries: per IP, kept 15 minutes (separate from the 2-minute buckets above)
const fails = new Map();
function tooMany(key, max) {
  const f = fails.get(key);
  return !!f && Date.now() - f.start < 15 * 60 * 1000 && f.n >= max;
}
function addFail(key) {
  const now = Date.now();
  let f = fails.get(key);
  if (!f || now - f.start > 15 * 60 * 1000) { f = { start: now, n: 0 }; fails.set(key, f); }
  f.n++;
}

function adminOk(req, ip) {
  if (!ADMIN_KEY) return 'off';
  if (tooMany('admin:' + ip, 5) || tooMany('admin:all', 40)) return 'locked';
  const given = Buffer.from(String(req.headers['x-admin-key'] || ''));
  const want = Buffer.from(ADMIN_KEY);
  if (given.length === want.length && crypto.timingSafeEqual(given, want)) return 'ok';
  addFail('admin:' + ip); addFail('admin:all');
  return 'bad';
}

// Saves the new hash as a Render environment variable and redeploys, so it survives restarts.
async function persist(version, stored) {
  if (!RENDER_API_KEY || !RENDER_SERVICE_ID) return { persisted: false, why: 'RENDER_API_KEY is not set' };
  const base = 'https://api.render.com/v1/services/' + encodeURIComponent(RENDER_SERVICE_ID);
  const headers = { Authorization: 'Bearer ' + RENDER_API_KEY, 'Content-Type': 'application/json', Accept: 'application/json' };
  try {
    const r = await fetch(base + '/env-vars/' + envKey(version), {
      method: 'PUT', headers, body: JSON.stringify({ value: stored }), signal: AbortSignal.timeout(15000),
    });
    if (!r.ok) return { persisted: false, why: 'Render said ' + r.status + ' (check RENDER_API_KEY)' };
    const d = await fetch(base + '/deploys', { method: 'POST', headers, body: '{}', signal: AbortSignal.timeout(15000) });
    return { persisted: true, redeploying: d.ok };
  } catch (e) {
    return { persisted: false, why: 'could not reach Render' };
  }
}

const ADMIN_PAGE = `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Galaxy Control Panel</title><style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
font-family:system-ui,Segoe UI,Arial,sans-serif;background:radial-gradient(circle at 30% 20%,#2b1458,#0b0618 70%);color:#eee}
.card{width:min(420px,92vw);background:#16102a;border:1px solid #3a2a66;border-radius:16px;padding:28px;box-shadow:0 10px 40px #0008}
h1{margin:0 0 4px;font-size:22px;color:#c9a8ff}p{color:#aaa;font-size:14px;margin:6px 0 18px}
label{display:block;font-size:13px;color:#bbb;margin:14px 0 6px}input,select{width:100%;padding:11px 12px;border-radius:10px;
border:1px solid #3a2a66;background:#0e0a1c;color:#fff;font-size:15px}button{width:100%;margin-top:20px;padding:12px;border:0;
border-radius:10px;background:#8a5cf6;color:#fff;font-size:15px;font-weight:600;cursor:pointer}button:hover{background:#9b72ff}
.msg{margin-top:16px;font-size:14px;min-height:20px}.ok{color:#6ee7a1}.bad{color:#ff7b7b}.warn{color:#ffd27a}.hide{display:none}
</style></head><body><div class="card">
<h1>Galaxy Control Panel</h1>
<div id="login"><p>Enter your admin key.</p><label>Admin key</label><input id="key" type="password" autocomplete="current-password">
<button onclick="login()">Log in</button></div>
<div id="panel" class="hide"><p>Change the password that Galaxy Client asks for. Everyone on that version must enter the new one.</p>
<label>Client version</label><select id="ver"></select>
<label>New password</label><input id="p1" type="password" autocomplete="new-password">
<label>Type it again</label><input id="p2" type="password" autocomplete="new-password">
<button onclick="save()">Change password</button><div id="info" class="msg"></div></div>
<div id="msg" class="msg"></div></div><script>
let key=sessionStorage.getItem('gk')||'';
async function api(path,body){const r=await fetch('/admin/api/'+path,{method:'POST',headers:{'Content-Type':'application/json','X-Admin-Key':key},body:JSON.stringify(body||{})});
let j={};try{j=await r.json()}catch(e){}return{code:r.status,j}}
function say(id,t,c){const e=document.getElementById(id);e.textContent=t;e.className='msg '+(c||'')}
async function login(){key=document.getElementById('key').value||key;const {code,j}=await api('status');
if(code!==200){say('msg',j.error||'Error','bad');return}sessionStorage.setItem('gk',key);
document.getElementById('login').classList.add('hide');document.getElementById('panel').classList.remove('hide');say('msg','');
const s=document.getElementById('ver');s.innerHTML='';j.versions.forEach(v=>{const o=document.createElement('option');o.value=v.version;
o.textContent=v.version+(v.changed?' (changed '+new Date(v.changed).toLocaleString()+')':'');s.appendChild(o)});
if(!j.persistent)say('info','Warning: RENDER_API_KEY is not set, so a new password goes back to the old one when the server restarts.','warn')}
async function save(){const a=document.getElementById('p1').value,b=document.getElementById('p2').value;
if(a.length<4){say('info','Use at least 4 characters.','bad');return}if(a!==b){say('info','The two passwords are different.','bad');return}
say('info','Saving...');const {code,j}=await api('password',{version:document.getElementById('ver').value,password:a});
if(code!==200){say('info',j.error||'Error','bad');return}document.getElementById('p1').value='';document.getElementById('p2').value='';
say('info',j.persisted?'Done! The new password works now. Players must enter it on their next launch.':'Changed for now, but NOT saved for good: '+j.why,j.persisted?'ok':'warn')}
if(key)login();document.getElementById('key').addEventListener('keydown',e=>{if(e.key==='Enter')login()});
</script></body></html>`;

async function handlePassword(req, res, url, ip) {
  if (req.method === 'GET' && (url.pathname === '/admin' || url.pathname === '/admin/')) {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store',
      'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer' });
    res.end(ADMIN_PAGE);
    return true;
  }
  if (req.method !== 'POST') return false;
  if (url.pathname === '/v1/unlock') {
    let body;
    try { body = await readJson(req); } catch { send(res, 400, { error: 'bad json' }); return true; }
    if (tooMany('unlock:' + ip, 10)) { send(res, 429, { error: 'too many tries' }); return true; }
    const version = VERSIONS.includes(body.version) ? body.version : VERSIONS[0];
    const pw = typeof body.password === 'string' ? body.password.slice(0, 128) : '';
    if (pw && checkPassword(pw, storedFor(version))) { send(res, 200, { ok: true }); return true; }
    addFail('unlock:' + ip);
    send(res, 401, { ok: false, error: 'wrong password' });
    return true;
  }
  if (url.pathname.startsWith('/admin/api/')) {
    const a = adminOk(req, ip);
    if (a === 'off') { send(res, 503, { error: 'The panel is off: set ADMIN_KEY in Render first.' }); return true; }
    if (a === 'locked') { send(res, 429, { error: 'Too many wrong keys. Wait 15 minutes.' }); return true; }
    if (a === 'bad') { send(res, 401, { error: 'Wrong admin key.' }); return true; }
    let body;
    try { body = await readJson(req); } catch { send(res, 400, { error: 'bad json' }); return true; }
    if (url.pathname === '/admin/api/status') {
      send(res, 200, { versions: VERSIONS.map((v) => ({ version: v, changed: changedAt.get(v) || null })),
        persistent: !!(RENDER_API_KEY && RENDER_SERVICE_ID) });
      return true;
    }
    if (url.pathname === '/admin/api/password') {
      const version = body.version;
      const pw = typeof body.password === 'string' ? body.password : '';
      if (!VERSIONS.includes(version)) { send(res, 400, { error: 'Unknown version.' }); return true; }
      if (pw.length < 4 || pw.length > 64) { send(res, 400, { error: 'Use 4 to 64 characters.' }); return true; }
      const stored = hashPassword(pw);
      passwords.set(version, stored); // works right away
      changedAt.set(version, Date.now());
      const p = await persist(version, stored);
      console.log('Client password changed for ' + version + (p.persisted ? ' (saved to Render)' : ' (NOT saved: ' + p.why + ')'));
      send(res, 200, { ok: true, ...p });
      return true;
    }
    send(res, 404, { error: 'not found' });
    return true;
  }
  return false;
}

async function handle(req, res) {
  const url = new URL(req.url, 'http://x');
  const ip = clientIp(req);
  if (await handlePassword(req, res, url, ip)) return;

  if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/health')) {
    let online = 0;
    for (const t of sessions.keys()) if (isOnline(t)) online++;
    return send(res, 200, { ok: true, service: 'galaxy-presence', online });
  }
  if (req.method !== 'POST') return send(res, 404, { error: 'not found' });
  if (limited('ip:' + ip, 240, 60000)) return send(res, 429, { error: 'slow down' });

  let body;
  try { body = await readJson(req); } catch { return send(res, 400, { error: 'bad json' }); }

  if (url.pathname === '/v1/auth') {
    if (limited('auth:' + ip, 20, 60000)) return send(res, 429, { error: 'slow down' });
    const username = typeof body.username === 'string' ? body.username : '';
    const serverId = typeof body.serverId === 'string' ? body.serverId : '';
    if (!/^[A-Za-z0-9_]{1,16}$/.test(username) || !/^-?[0-9a-f]{1,40}$/.test(serverId)) {
      return send(res, 400, { error: 'bad request' });
    }
    let profile;
    try { profile = await verifyWithMojang(username, serverId); }
    catch { return send(res, 502, { error: 'mojang unreachable' }); }
    const uuid = profile && dashed(profile.id);
    if (!uuid) return send(res, 403, { error: 'not verified' });

    const name = profile.name || username;
    return send(res, 200, register(uuid, name, true));
  }

  if (url.pathname === '/v1/auth-offline') {
    if (limited('auth:' + ip, 20, 60000)) return send(res, 429, { error: 'slow down' });
    const username = typeof body.username === 'string' ? body.username : '';
    if (!/^[A-Za-z0-9_.]{1,16}$/.test(username)) return send(res, 400, { error: 'bad request' });
    const offline = offlineUuid(username);
    // never let a cracked sign-in replace a verified premium session of the same name
    const cur = byName.get(username.toLowerCase());
    const curS = cur && sessions.get(cur);
    if (curS && curS.verified && isOnline(cur)) return send(res, 409, { error: 'name in use by a verified player' });
    return send(res, 200, register(offline, username, false));
  }

  const s = session(body.token);
  if (!s) return send(res, 401, { error: 'sign in again' });
  if (typeof body.plus === 'boolean') s.plus = body.plus;

  if (url.pathname === '/v1/heartbeat') {
    return send(res, 200, { ok: true });
  }

  if (url.pathname === '/v1/online') {
    const list = Array.isArray(body.uuids) ? body.uuids.slice(0, MAX_LOOKUP) : [];
    const online = []; const plus = [];
    for (const raw of list) {
      const id = dashed(raw);
      if (!id) continue;
      const t = byUuid.get(id);
      if (!isOnline(t)) continue;
      online.push(id);
      if (sessions.get(t).plus) plus.push(id);
    }
    const names = Array.isArray(body.names) ? body.names.slice(0, MAX_LOOKUP) : [];
    const onlineNames = []; const plusNames = [];
    for (const raw of names) {
      if (typeof raw !== 'string' || raw.length > 32) continue;
      const t = byName.get(raw.toLowerCase());
      if (!isOnline(t)) continue;
      onlineNames.push(raw);
      if (sessions.get(t).plus) plusNames.push(raw);
    }
    return send(res, 200, { online, plus, onlineNames, plusNames });
  }

  return send(res, 404, { error: 'not found' });
}

// forget idle sessions + old rate-limit buckets
setInterval(() => {
  const now = Date.now();
  for (const [t, s] of sessions) {
    if (now - s.lastSeen > TOKEN_IDLE_MS) dropSession(t);
  }
  for (const [k, b] of buckets) if (now - b.start > 120000) buckets.delete(k);
  for (const [k, f] of fails) if (now - f.start > 15 * 60 * 1000) fails.delete(k);
}, 60000).unref();

http.createServer((req, res) => {
  handle(req, res).catch((e) => { console.error(e); send(res, 500, { error: 'server error' }); });
}).listen(PORT, '0.0.0.0', () => {
  console.log(`Galaxy presence server on port ${PORT}${TEST_MODE ? ' (INSECURE TEST MODE)' : ''}`);
});

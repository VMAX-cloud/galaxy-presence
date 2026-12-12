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

async function handle(req, res) {
  const url = new URL(req.url, 'http://x');
  const ip = clientIp(req);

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
}, 60000).unref();

http.createServer((req, res) => {
  handle(req, res).catch((e) => { console.error(e); send(res, 500, { error: 'server error' }); });
}).listen(PORT, '0.0.0.0', () => {
  console.log(`Galaxy presence server on port ${PORT}${TEST_MODE ? ' (INSECURE TEST MODE)' : ''}`);
});

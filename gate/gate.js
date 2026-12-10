#!/usr/bin/env node
/**
 * DSH Gate v4 —— 设备 Cookie 白名单
 *
 * 架构：
 *   手机 → Cloudflare → cloudflared → [本脚本 :3081] → dsh web :3080
 *
 * 鉴权模型：
 *   1. 设备 Cookie（1 年）是主键 —— 注册过的设备直接进，无需任何输入
 *   2. 密码只在两处用：
 *        a) 首次注册设备（白名单为空时的引导）
 *        b) 本机（127.0.0.1）应急入口 / 添加新设备
 *
 * 为什么不用 WebAuthn：
 *   华为浏览器（ArkWeb）只报 "partial passkey support"，isUVPAA() 返回 true
 *   但 create() 抛 NotAllowedError 且不弹窗。已实测确认（2026-12-06）。
 *
 * 用法：
 *   node gate.js                    启动
 *   node gate.js --set-password     改密码
 *   node gate.js --list-devices     查看已授权设备
 *   node gate.js --add-device NAME  本机手工添加一个设备（生成配对链接）
 *   node gate.js --remove-device ID 撤销设备
 *   node gate.js --reset-devices    清空白名单（下次访问将允许重新引导）
 */
'use strict';

const http = require('node:http');
const net = require('node:net');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const readline = require('node:readline');

// ── 参数 ──────────────────────────────────────────────────────────────
function arg(name, def) {
  const i = process.argv.indexOf('--' + name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : def;
}
const PORT     = parseInt(arg('port', '3081'), 10);
const UP_PORT  = parseInt(arg('upstream', '3080'), 10);
const UP_HOST  = arg('upstream-host', '127.0.0.1');

// ── 无私有域名模式 ────────────────────────────────────────────────────
// 没有自己域名时，上游（ngrok 随机域名、Cloudflare Quick Tunnel、localhost.run）
// 给的地址要么每次变、要么会把 Host 改写 —— 这些都没法提前写进 DSH 的 trustedHosts。
//
// 解法：让 gate 自己成为信任边界。转发时把 Host 统一改成 DSH 自己的 bind 地址，
// 并剥掉浏览器带来的 Origin 与 sec-fetch-*。DSH 的三道门因此全过：
//   门 1  Host 是 loopback/bind 地址           → 过
//   门 2  sec-fetch-site 不存在（不是 cross-site）→ 过
//   门 3  没有 Origin（源码里直接 return true）  → 过
//
// 于是同一个 gate，配 --forward-host 就能接任意临时域名，且**不用改 DSH 配置**。
const FORWARD_HOST = arg('forward-host', '');

function applyUpstreamRewrite(headers) {
  if (!FORWARD_HOST) return headers;
  headers.host = FORWARD_HOST;
  delete headers.origin;
  delete headers['sec-fetch-site'];
  delete headers['sec-fetch-mode'];
  delete headers['sec-fetch-dest'];
  delete headers['sec-fetch-user'];
  return headers;
}
const SESS_TTL = parseInt(arg('ttl', '604800'), 10) * 1000;
const DEVICE_TTL = 180 * 24 * 3600;   // 设备 Cookie 180 天（ArkWeb 对超长 Max-Age 可能不保存）

const C_PAGE   = 'dsh_gate_page';
const C_SESS   = 'dsh_gate_sess';
const C_DEVICE = 'dsh_device';
const PW_FILE      = path.join(__dirname, 'gate-password.json');
const DEVICE_FILE  = path.join(__dirname, 'gate-devices.json');
const TEMP_PW_FILE = path.join(__dirname, 'gate-temp-passwords.json');

const C_TEMP    = 'dsh_temp';

// ── 日志设施 ──────────────────────────────────────────────────────────
// 三个落点，各管一件事，互不混写（并发写同一个文件会互相截断）：
//   gate-access.log  每个请求一行：谁、什么方法、什么路径、结果码、耗时、凭证足印
//   gate-audit.log   认证事件：密码尝试成功/失败、触发限速、发放临时通行、设备变动
//   stdout(gate.log) 启动横幅与关键事件（由启动器重定向）
// 铁律：日志里绝不出现密码明文、cookie 值、绑定令牌。只记"有没有、对不对、第几次"。
const ACCESS_LOG = path.join(__dirname, 'gate-access.log');
const AUDIT_LOG  = path.join(__dirname, 'gate-audit.log');
// 临时密码录入原文单独成文，**加密存储**：文件含提交内容，其中可能有部分真实密码。
// 密钥独立存放在 gate-attempt.key（0o600），与日志分离；用 node gate.js --decrypt-attempts 查看。
const TEMP_ATTEMPT_LOG = path.join(__dirname, 'gate-temp-attempts.log');
const TEMP_ATTEMPT_KEY = path.join(__dirname, 'gate-attempt.key');

function stamp() { return new Date().toISOString(); }
function writeLog(file, line) {
  try { fs.appendFileSync(file, line + '\n'); } catch { }
}
// 只在一处完成"敏感值脱水"：绝不把 cookie/密码原文写进任何日志
function auditEvent(channel, ok, ip, req, extra) {
  const ua = String((req && req.headers['user-agent']) || '').slice(0, 150);
  writeLog(AUDIT_LOG,
    stamp() + ' AUTH channel=' + channel +
    ' result=' + (ok ? 'OK' : 'FAIL') +
    ' ip=' + ip +
    ' ua="' + ua + '"' +
    (extra ? ' ' + extra : ''));
}
function rotateLog(file, maxBytes) {
  try {
    if (fs.statSync(file).size <= maxBytes) return;
    const bak = file + '.1';
    try { fs.unlinkSync(bak); } catch { }
    fs.renameSync(file, bak);
  } catch { }
}

// ── 临时密码录入记录（加密）────────────────────────────────────
// 目的：事后判断攻击者对该组密码掌握到什么程度。
// 记录提交原文并逐项标注是否命中真实记录 —— 提交内容可能包含部分真实密码，
// 只看原文无法分辨，必须带命中标记。
//
// 存储方式：AES-256-GCM 逐行加密，密钥独立存于 gate-attempt.key。
// 日志与密钥分离，单独拿走日志文件无法还原内容。
// 查看方式：node gate.js --decrypt-attempts
let _attemptKey = null;
function attemptKey() {
  if (_attemptKey) return _attemptKey;
  try {
    const k = fs.readFileSync(TEMP_ATTEMPT_KEY);
    if (k.length === 32) { _attemptKey = k; return _attemptKey; }
  } catch { }
  const k = crypto.randomBytes(32);
  try { fs.writeFileSync(TEMP_ATTEMPT_KEY, k, { mode: 0o600 }); } catch { }
  _attemptKey = k;
  return _attemptKey;
}
// iv(12) | tag(16) | ciphertext → base64，一行一条
function sealAttempt(text) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', attemptKey(), iv);
  const ct = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64');
}
function openAttempt(b64) {
  const b = Buffer.from(b64, 'base64');
  if (b.length < 29) throw new Error('too short');
  const iv = b.subarray(0, 12), tag = b.subarray(12, 28), ct = b.subarray(28);
  const d = crypto.createDecipheriv('aes-256-gcm', attemptKey(), iv);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]).toString('utf8');
}

let _attemptHeaderDone = false;
function ensureAttemptHeader() {
  if (_attemptHeaderDone) return;
  _attemptHeaderDone = true;
  try {
    if (!fs.existsSync(TEMP_ATTEMPT_LOG) || fs.statSync(TEMP_ATTEMPT_LOG).size === 0) {
      fs.writeFileSync(TEMP_ATTEMPT_LOG,
        '# 临时密码录入记录（AES-256-GCM 加密，每行一条）\n' +
        '# 记录每次失败的三项提交原文，可能包含真实密码。查看：node gate.js --decrypt-attempts\n' +
        '# 密钥在 gate-attempt.key；该文件丢失则历史记录无法还原。\n',
        { mode: 0o600 });
    }
  } catch { }
}
// 只要有任意一项不正确就记全部三项（含命中的真密码），并标注命中情况
function logTempAttempt(ip, req, inputs, failCount) {
  ensureAttemptHeader();
  const ua = String((req && req.headers['user-agent']) || '').slice(0, 90);
  const out = [
    stamp() + ' TEMP_FAIL ip=' + ip + ' fail=' + failCount + ' ua="' + ua + '"',
  ];
  for (let i = 0; i < inputs.length; i++) {
    out.push('    p' + (i + 1) + ' = ' + JSON.stringify(inputs[i]));
  }
  writeLog(TEMP_ATTEMPT_LOG, sealAttempt(out.join('\n')));
}
// 给所有 console.log 补时间戳（启动器把 stdout 重定向到 gate\gate.log）
(function stampConsole() {
  const raw = console.log.bind(console);
  console.log = (...a) => raw(stamp(), ...a);
})();

// DSH 自己的认证 cookie（由 gate 代签，让通过 gate 的设备免去手工配 token）
const DSH_HOME   = process.env.DSH_HOME || path.join(require('node:os').homedir(), '.dsh');
const DSH_CRED   = path.join(DSH_HOME, '.credentials.yaml');
const DSH_COOKIE_TTL_DAYS = 30;
const TEMP_TTL  = 30 * 60 * 1000;     // 临时通行 30 分钟（到点凭证作废并强制回到登录门）
const tempTokens = new Map();        // token -> expire

// ── 密码 ──────────────────────────────────────────────────────────────
function hashPassword(p) {
  const salt = crypto.randomBytes(16);
  return { v: 1, alg: 'scrypt', salt: salt.toString('base64'),
           hash: crypto.scryptSync(p, salt, 32).toString('base64') };
}
function readCred() {
  try {
    const j = JSON.parse(fs.readFileSync(PW_FILE, 'utf8'));
    if (j && j.alg === 'scrypt' && j.salt && j.hash) return j;
  } catch { }
  return null;
}
// scrypt 异步化：crypto.scryptSync 会阻塞事件循环，每次校验（9 次 3x3 比对）
// 约 400-500ms，期间 gate 无法处理任何其他请求 —— 未认证者可用少量并发请求
// 让已授权设备的轮询、WS 心跳全部卡住。改用线程池版本的 scrypt。
const { promisify: __promisify } = require('node:util');
const scryptAsync = __promisify(crypto.scrypt);
async function scryptHash(pwd, salt, len) {
  try { return await scryptAsync(pwd, salt, len); } catch { return null; }
}

async function verifyPassword(p) {
  const rec = readCred();
  if (!rec) return false;
  const salt = Buffer.from(rec.salt, 'base64');
  const expect = Buffer.from(rec.hash, 'base64');
  const got = await scryptHash(p, salt, expect.length);
  if (!got) return false;
  return got.length === expect.length && crypto.timingSafeEqual(got, expect);
}
// ── DSH 认证 cookie 代签 ────────────────────────────────────────────
function b64url(buf) {
  return Buffer.from(buf).toString('base64')
    .replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}
function readDshSecret() {
  try {
    const y = fs.readFileSync(DSH_CRED, 'utf8');
    // 找 client-connection/browser-session 段的 secret
    const i = y.indexOf('client-connection/browser-session:');
    if (i < 0) return null;
    const tail = y.slice(i, i + 400);
    const m = tail.match(/secret:\s*([A-Za-z0-9_-]+)/);
    return m ? m[1] : null;
  } catch (e) {
    try { fs.appendFileSync(path.join(__dirname, 'gate-access.log'), '[dsh-cookie] readDshSecret EX = ' + e.message + ' path=' + DSH_CRED + '\n'); } catch {}
    return null;
  }
}
// authority：DSH 用 "webServer.protocol" 决定 secure。
// 我们的 dsh web 是 http://127.0.0.1:3080，所以 secure=false，
// authority 取 url.host（纯 host，不带协议、不带端口）。
function dshAuthority(req) {
  // 无域名模式：DSH 实际看到的是 FORWARD_HOST，代签的 authority 必须与它一致。
  // 不一致不会报错，只会被静默判为未认证（"dsh web authentication required"）。
  if (FORWARD_HOST) return FORWARD_HOST.replace(/:443$/, '');
  const host = String(req.headers['host'] || '').trim();
  if (!host) return null;
  // 去掉默认端口，保留 host
  return host.replace(/:443$/, '');
}
function buildDshCookieName(authority) {
  return 'dsh-auth-' + b64url(crypto.createHash('sha256').update(authority).digest());
}
function buildDshCookieValue(authority, secretB64) {
  const secret = Buffer.from(secretB64, 'base64url');
  if (secret.length !== 32) return null;
  const now = Date.now();
  const payload = {
    version: 1,
    authority,
    issuedAt: now,
    expiresAt: now + DSH_COOKIE_TTL_DAYS * 86400000,
  };
  const body = b64url(Buffer.from(JSON.stringify(payload), 'utf8'));
  const sig = b64url(crypto.createHmac('sha256', secret).update(body).digest());
  return 'v1.' + body + '.' + sig;
}
// 返回可直接附加到 Set-Cookie 的字符串
function makeDshSetCookie(req) {
  const authority = dshAuthority(req);
  const secret = readDshSecret();
  if (!authority || !secret) return null;
  const value = buildDshCookieValue(authority, secret);
  if (!value) return null;
  const name = buildDshCookieName(authority);
  const maxAge = DSH_COOKIE_TTL_DAYS * 86400;
  return `${name}=${value}; Max-Age=${maxAge}; Path=/; HttpOnly; SameSite=Strict`;
}

// 通用：验证某个明文是否匹配一条记录（异步，不阻塞事件循环）
async function verifyHash(input, rec) {
  if (!rec || rec.alg !== 'scrypt' || !rec.salt || !rec.hash) return false;
  const salt = Buffer.from(rec.salt, 'base64');
  const expect = Buffer.from(rec.hash, 'base64');
  const got = await scryptHash(input, salt, expect.length);
  if (!got) return false;
  return got.length === expect.length && crypto.timingSafeEqual(got, expect);
}

function loadTempPasswords() {
  try {
    const j = JSON.parse(fs.readFileSync(TEMP_PW_FILE, 'utf8'));
    return Array.isArray(j.passwords) ? j.passwords : [];
  } catch { return []; }
}
function saveTempPasswords(list) {
  fs.writeFileSync(TEMP_PW_FILE, JSON.stringify({ v: 1, passwords: list }, null, 2), { mode: 0o600 });
}

// 三个密码，顺序无关：输入的三个值必须各自匹配三条记录中的不同一条
// 三项比对：**不做短路**。无论前面几项是否命中，9 次 scrypt 全部执行完毕，
// 使响应时间与「猜中了几项」无关。否则响应时间会成为侧信道：
// 第一个输入就错时只跑 3 次 scrypt（约 90ms），第一个对、第二个错要跑 6 次（180ms），
// 全对跑 9 次（270ms）——攻击者可用计时把联合猜测拆成三次独立猜测。
//
// 只返回成功与否。命中细节不外传、不写日志 —— 由人自行比对，避免日志成为
// 「哪个是真密码」的判定依据。
async function verifyTempTriple(inputs) {
  const creds = loadTempPasswords();
  const list = (inputs || []).map((x) => String(x || ''));
  if (creds.length !== 3 || list.length !== 3) return false;
  if (list.some((x) => !x)) return false;

  // 3×3 全量比对，九次 scrypt 并发提交、一个不少。
  // 不管命中几项都跑满九次，响应时间与「猜中几项」无关（防时间侧信道）；
  // 并发执行则把墙钟时间从约 460ms 压到线程池能并行的程度，且不阻塞事件循环。
  const matrix = await Promise.all(
    list.map((inp) => Promise.all(creds.map((c) => verifyHash(inp, c))))
  );

  // 贪心分配：每个输入占用一条尚未被占用的记录
  const used = new Set();
  for (let i = 0; i < matrix.length; i++) {
    for (let j = 0; j < creds.length; j++) {
      if (used.has(j)) continue;
      if (matrix[i][j]) { used.add(j); break; }
    }
  }
  return used.size === 3;
}

function issueTempToken() {
  const tok = crypto.randomBytes(24).toString('base64url');
  tempTokens.set(tok, Date.now() + TEMP_TTL);
  return tok;
}
function checkTempToken(tok) {
  if (!tok) return false;
  const exp = tempTokens.get(tok);
  if (!exp) return false;
  if (Date.now() > exp) { tempTokens.delete(tok); return false; }
  return true;
}

async function setTempPasswordsInteractive() {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const ask = (q) => new Promise((r) => rl.question(q, r));
  const got = [];
  for (let i = 1; i <= 3; i++) {
    const p = await ask('第 ' + i + ' 个临时密码: ');
    if (!p || p.length < 4) { rl.close(); console.error('太短（至少 4 位），未修改'); process.exit(1); }
    got.push(p);
  }
  rl.close();
  if (new Set(got).size !== 3) { console.error('三个密码不能相同，未修改'); process.exit(1); }
  saveTempPasswords(got.map(hashPassword));
  console.log('已写入 ' + TEMP_PW_FILE + '（三个密码，顺序无关）');
  process.exit(0);
}

async function setPasswordInteractive() {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const ask = (q) => new Promise((r) => rl.question(q, r));
  const p1 = await ask('设置新密码: ');
  const p2 = await ask('再输一次: ');
  rl.close();
  if (!p1 || p1 !== p2) { console.error('两次不一致，未修改'); process.exit(1); }
  if (p1.length < 6) { console.error('至少 6 位，未修改'); process.exit(1); }
  fs.writeFileSync(PW_FILE, JSON.stringify(hashPassword(p1), null, 2), { mode: 0o600 });
  console.log('已写入 ' + PW_FILE);
  process.exit(0);
}

// ── 设备白名单 ────────────────────────────────────────────────────────
// 缓存：避免每个请求都同步读盘（WS + 流式 API 下是持续 IO）。
// 用 mtime 判断文件是否被 CLI 改过，改了才重读。
let _devCache = null;
let _devMtime = 0;
function loadDevices() {
  try {
    const st = fs.statSync(DEVICE_FILE);
    if (_devCache && st.mtimeMs === _devMtime) return _devCache;
    const j = JSON.parse(fs.readFileSync(DEVICE_FILE, 'utf8'));
    _devCache = Array.isArray(j.devices) ? j.devices : [];
    _devMtime = st.mtimeMs;
    return _devCache;
  } catch { return []; }
}
function saveDevices(list) {
  fs.writeFileSync(DEVICE_FILE, JSON.stringify({ devices: list }, null, 2), { mode: 0o600 });
  _devCache = list;
  try { _devMtime = fs.statSync(DEVICE_FILE).mtimeMs; } catch { _devMtime = 0; }
}
function findDevice(id) {
  if (!id) return null;
  return loadDevices().find((d) => d.id === id) || null;
}
const BIND_TTL_MS = 10 * 60 * 1000;   // 绑定链接 10 分钟有效，且只能使用一次

function addDevice(label, ua) {
  const list = loadDevices();
  const d = {
    id: crypto.randomBytes(24).toString('base64url'),
    label: label || 'device',
    ua: String(ua || '').slice(0, 120),
    createdAt: new Date().toISOString(),
    lastSeen: new Date().toISOString(),
  };
  list.push(d);
  saveDevices(list);
  return d;
}

// 为某台设备签发一次性绑定令牌（token 与设备 id 分离，URL 里只出现 token）
// ── 限速的并发保护 ────────────────────────────────────────────
// 异步校验会让出事件循环，导致 check(count) → await → count++ 之间出现窗口：
// 并发请求都读到同一个未满的计数、全都通过检查、全都跑完 scrypt 才一起递增，
// 限速因此失效（实测同 IP 20 并发 → 20 个 401、零个 429）。
//
// 两个手段：
//   1. 预占：在让出事件循环之前先把本次尝试计入，成功时再回滚；
//   2. 同源串行锁：同一来源同时只允许一个校验在飞行，其余立即 429。
const verifyInFlight = new Set();

function reserveAttempt(ip) {
  const f = failures.get(ip) || { count: 0, since: Date.now() };
  f.count++;
  failures.set(ip, f);
  noteFail();
  return f;
}
function releaseAttempt(ip) {
  const f = failures.get(ip);
  if (f) {
    f.count = Math.max(0, f.count - 1);
    if (f.count <= 0) failures.delete(ip); else failures.set(ip, f);
  }
  if (globalFail.count > 0) globalFail.count--;
}

function issueBindToken(deviceId) {
  const list = loadDevices();
  const hit = list.find((x) => x.id === deviceId);
  if (!hit) return null;
  hit.bind = {
    token: crypto.randomBytes(18).toString('base64url'),
    expires: Date.now() + BIND_TTL_MS,
    used: false,
  };
  saveDevices(list);
  return hit.bind.token;
}

// 消费绑定令牌：返回设备对象或 {error}
function consumeBindToken(token) {
  if (!token) return { error: 'missing' };
  const list = loadDevices();
  const hit = list.find((x) => x.bind && x.bind.token === token);
  if (!hit) return { error: 'invalid' };
  if (hit.bind.used) return { error: 'used' };
  if (Date.now() > hit.bind.expires) return { error: 'expired' };
  hit.bind.used = true;
  hit.bind.usedAt = new Date().toISOString();
  saveDevices(list);
  return { device: hit };
}
function touchDevice(d) {
  const list = loadDevices();
  const hit = list.find((x) => x.id === d.id);
  if (hit) { hit.lastSeen = new Date().toISOString(); saveDevices(list); }
}

// ── 票据 ──────────────────────────────────────────────────────────────
const pageTickets = new Map();
const sessions    = new Map();
// 来自本机入口（/__gate/local）的会话。这类会话是"人在这台机器前"，不是某台已登记设备，
// 绝不能在补种逻辑里被换成"最新一台设备"的 id —— 否则电脑上会凭空拿到手机的设备凭证。
const localSessions = new Set();
const failures    = new Map();
const TICKET_MS = 2 * 60 * 1000;
const FAIL_LIMIT = 10;
const FAIL_WINDOW_MS = 10 * 60 * 1000;

// 全局失败计数：per-IP 限速可被 IPv6 /64 换地址绕过，这里再加一层不看来源的总闸。
let globalFail = { count: 0, since: Date.now() };
const GLOBAL_FAIL_LIMIT  = 50;
const GLOBAL_FAIL_WINDOW = 15 * 60 * 1000;

function globalLocked() {
  const now = Date.now();
  if (now - globalFail.since > GLOBAL_FAIL_WINDOW) {
    globalFail = { count: 0, since: now };
  }
  return globalFail.count >= GLOBAL_FAIL_LIMIT;
}
function noteFail() { globalFail.count++; }

function issuePair() {
  const page = crypto.randomBytes(24).toString('base64url');
  const sess = crypto.randomBytes(24).toString('base64url');
  pageTickets.set(page, Date.now() + TICKET_MS);
  sessions.set(sess, Date.now() + SESS_TTL);
  return { page, sess };
}
// 只发一次性主文档票据，不建会话。临时通行专用：临时通行不能带长期会话。
function issuePageTicket() {
  const page = crypto.randomBytes(24).toString('base64url');
  pageTickets.set(page, Date.now() + TICKET_MS);
  return page;
}
function consumeTicket(t) {
  const exp = pageTickets.get(t);
  if (!exp) return false;
  pageTickets.delete(t);
  return Date.now() <= exp;
}
function touchSession(s) {
  const exp = sessions.get(s);
  if (!exp) return false;
  if (Date.now() > exp) { sessions.delete(s); return false; }
  sessions.set(s, Date.now() + SESS_TTL);
  return true;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of pageTickets) if (now > v) pageTickets.delete(k);
  for (const [k, v] of sessions) if (now > v) sessions.delete(k);
  for (const [k, v] of failures) if (now - v.since > FAIL_WINDOW_MS) failures.delete(k);
  for (const s of localSessions) if (!sessions.has(s)) localSessions.delete(s);
  // 到期的临时票直接抹掉，别指望"下次被访问时才删"——否则内存里会一直留着已失效的 token
  for (const [k, v] of tempTokens) if (now > v) tempTokens.delete(k);
  rotateLog(ACCESS_LOG, 8 * 1024 * 1024);   // 访问日志超 8MB 切一份
  rotateLog(AUDIT_LOG, 2 * 1024 * 1024);    // 审计日志超 2MB 切一份
}, 60_000).unref();

// ── 工具 ──────────────────────────────────────────────────────────────
function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    const name = part.slice(0, i).trim();
    const raw = part.slice(i + 1).trim();
    // decodeURIComponent 遇到畸形转义（如 %zz、%E0%A4%A）会抛 URIError。
    // 这里在 async handler 里被调用，异常会变成 unhandledRejection 直接终止进程 ——
    // 一条 `Cookie: a=%zz` 就能让服务永久下线，且不需要任何凭证。
    // 解码失败时按原值使用：认不出来就是认不出来，交给后续的 === 比对去拒绝。
    let value = raw;
    try { value = decodeURIComponent(raw); } catch { value = raw; }
    out[name] = value;
  }
  return out;
}
function clientIp(req) {
  const xff = req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || '';
  return String(xff).split(',')[0].trim() || req.socket.remoteAddress || 'unknown';
}
// 本机判定：没经过 Cloudflare / 反向代理
function isLocalRequest(req) {
  if (req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for']) return false;
  const ip = req.socket.remoteAddress || '';
  return ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1';
}
function isDocumentRequest(req) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return false;
  const accept = String(req.headers.accept || '');
  const p = (req.url || '/').split('?')[0];
  const docPath = p === '/' || p === '/index.html' || p === '';
  return docPath && (accept.includes('text/html') || accept === '' || accept === '*/*');
}
function readBody(req, limit = 8192) {
  return new Promise((resolve, reject) => {
    const chunks = []; let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { reject(new Error('too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
function escapeHtml(s) {
  return String(s).replace(/[<>&"]/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;' }[c]));
}

// ── 页面 ──────────────────────────────────────────────────────────────
const CSS = `
  :root{color-scheme:light dark}*{box-sizing:border-box}
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
       background:#f5f5f7;font:15px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif;color:#1d1d1f}
  .card{width:min(92vw,380px);padding:28px 24px;background:#fff;border-radius:14px;
        box-shadow:0 6px 28px rgba(0,0,0,.08)}
  h1{margin:0 0 6px;font-size:19px;font-weight:600}
  .sub{margin:0 0 18px;font-size:13px;color:#86868b}
  input{width:100%;padding:12px 14px;font-size:16px;border:1px solid #d2d2d7;border-radius:9px;outline:none}
  input:focus{border-color:#2f6bff;box-shadow:0 0 0 3px rgba(47,107,255,.12)}
  button{width:100%;margin-top:14px;padding:12px;font-size:15px;font-weight:500;color:#fff;
         background:#2f6bff;border:0;border-radius:9px;cursor:pointer}
  button:active{opacity:.85}
  .msg{margin:0 0 14px;padding:10px 12px;font-size:13px;color:#b00020;background:#fff0f0;border-radius:8px}
  .ok{margin:0 0 14px;padding:10px 12px;font-size:13px;color:#1a7f37;background:#eefbf1;border-radius:8px}
  .foot{margin-top:18px;font-size:11px;color:#a1a1a6;text-align:center;line-height:1.6}
  code{background:#f0f0f3;padding:1px 5px;border-radius:4px;font-size:12px}
  @media (prefers-color-scheme:dark){
    body{background:#000;color:#f5f5f7}.card{background:#1c1c1e;box-shadow:none}
    .sub,.foot{color:#8e8e93}input{background:#2c2c2e;border-color:#3a3a3c;color:#f5f5f7}
    code{background:#2c2c2e}
  }`;

function page(opts) {
  const { mode, message, dev } = opts || {};
  const msg = message ? `<p class="msg">${escapeHtml(message)}</p>` : '';

  if (mode === 'blocked') {
    return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>DSH</title>
<style>${CSS}</style></head><body><div class="card">
<h1>此网页为私人 DSH 服务端</h1>
<p class="sub">由 Cloudflare 保护，如有紧急需要请使用临时白名单入口。</p>
${msg}
<button type="button" id="tbtn" onclick="document.getElementById('tform').style.display='block';this.style.display='none'">临时白名单入口</button>
<form id="tform" method="POST" action="/__gate/temp" style="display:none;margin-top:14px">
  <p class="sub">输入三个临时密码（顺序不限）</p>
  <input type="password" name="p1" autocomplete="off" placeholder="一" required style="margin-bottom:8px">
  <input type="password" name="p2" autocomplete="off" placeholder="二" required style="margin-bottom:8px">
  <input type="password" name="p3" autocomplete="off" placeholder="三" required>
  <button type="submit">提交</button>
</form>
</div></body></html>`;
  }

  if (mode === 'register') {
    return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>DSH 设备登记</title>
<style>${CSS}</style></head><body><div class="card">
<h1>DSH 初始化</h1>
<p class="sub">请输入访问密码。</p>
${msg}
<form method="POST" action="/__gate/register">
  <input type="password" name="password" autocomplete="current-password" autofocus required placeholder="访问密码">
  <button type="submit">进入</button>
</form>
</div></body></html>`;
  }

  // mode === 'local'
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>DSH 本机入口</title>
<style>${CSS}</style></head><body><div class="card">
<h1>本机入口</h1>
<p class="sub">输入访问密码。</p>
${msg}
<form method="POST" action="/__gate/local">
  <input type="password" name="password" autocomplete="current-password" autofocus required placeholder="访问密码">
  <button type="submit">进入</button>
</form>
<p class="foot">管理命令见 gate 目录下的 README。</p>
</div></body></html>`;
}

function sendPage(res, status, opts, extra) {
  const h = {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'x-frame-options': 'DENY',
    'referrer-policy': 'no-referrer',
  };
  if (extra && extra.setCookie) h['set-cookie'] = extra.setCookie;
  res.writeHead(status, h);
  res.end(page(opts));
}

// ── 转发 ──────────────────────────────────────────────────────────────
// ── prompt 正文抓取 ────────────────────────────────────────────
// 只针对进入 DSH 的「用户指令」类请求，抓一份摘要挂到 req.__prompt 上，
// 由访问日志在 finish 时带出。不缓冲超过 8KB，不影响转发路径。
const PROMPT_RE = /\/api\/[^?]*\/(prompt|steer|message)/i;
function simplifyPrompt(raw) {
  if (!raw) return null;
  const s = String(raw).trim();
  if (!s) return null;
  let text = null;
  try {
    const j = JSON.parse(s);
    // 正文在 ContentBlock[] 里：ACP 规范用 prompt，DSH Web 端发的是 content，
    // 两个都要认；块内正文在 type=text 的 text 字段。
    const pickBlocks = (arr) => {
      if (!Array.isArray(arr)) return null;
      const out = [];
      for (const b of arr) {
        if (typeof b === 'string') { out.push(b); continue; }
        if (!b || typeof b !== 'object') continue;
        if (b.type === 'text' && typeof b.text === 'string') { out.push(b.text); continue; }
        if (b.type === 'resource_link') { out.push('[引用:' + (b.name || b.uri || '文件') + ']'); continue; }
        if (typeof b.text === 'string') { out.push(b.text); continue; }
      }
      return out.length ? out.join(' ') : null;
    };
    const ARRAY_KEYS = ['prompt', 'content'];
    const walk = (o, d) => {
      if (d > 8 || !o || typeof o !== 'object') return null;
      for (const k of ARRAY_KEYS) {
        if (Array.isArray(o[k])) {
          const got = pickBlocks(o[k]);
          if (got) return got;
        }
      }
      for (const k of Object.keys(o)) {
        const v = o[k];
        if (v && typeof v === 'object') {
          const got = walk(v, d + 1);
          if (got) return got;
        }
      }
      return null;
    };
    text = walk(j, 0);
  } catch { /* 非 JSON，按原文处理 */ }
  if (!text) text = s;   // 找不到内容块就退回原文
  // 压成单行并截断，避免破坏日志一行的结构
  const one = text.replace(/[\r\n\t]+/g, ' ').replace(/\s{2,}/g, ' ').trim();
  return one.length > 300 ? one.slice(0, 299) + '…' : one;
}
function maybeCapturePrompt(req) {
  try {
    if (req.method !== 'POST') return;
    if (!PROMPT_RE.test(req.url || '')) return;
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      if (size >= 8192) return;
      chunks.push(c);
      size += c.length;
    });
    req.on('end', () => {
      try { req.__prompt = simplifyPrompt(Buffer.concat(chunks).toString('utf8')); } catch { }
    });
  } catch { }
}

function proxyHttp(req, res, extra, extraResHeaders) {
  const headers = Object.assign({}, req.headers, extra || {});
  // 进入 DSH 的 prompt / steer / message 类请求，抓一份正文摘要供审计与窗口显示。
  // 只旁路监听 data（pipe 仍照常把数据送给上游），最多缓冲 8KB。
  maybeCapturePrompt(req);
  if (headers.cookie) {
    const kept = headers.cookie.split(';')
      .filter((c) => { const n = c.trim();
        return !n.startsWith(C_PAGE + '=') && !n.startsWith(C_SESS + '=') && !n.startsWith(C_DEVICE + '=') && !n.startsWith(C_TEMP + '=') && !n.startsWith(C_TEMP + '='); })
      .join(';').trim();
    if (kept) headers.cookie = kept; else delete headers.cookie;
  }
  headers['x-forwarded-proto'] = 'https';
  applyUpstreamRewrite(headers);
  const up = http.request({
    host: UP_HOST, port: UP_PORT, method: req.method, path: req.url, headers,
  }, (upRes) => {
    // extraResHeaders 只能改响应头，不能改状态码和 body —— 用于给浏览器挂 Refresh 之类的指令
    const outHeaders = Object.assign({}, upRes.headers, extraResHeaders || {});
    res.writeHead(upRes.statusCode || 502, outHeaders);
    upRes.pipe(res);
  });
  up.on('error', (e) => {
    if (!res.headersSent) {
      res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('upstream unavailable: ' + e.message);
    } else res.destroy();
  });
  req.pipe(up);
}
function proxyRaw(req, res, host, port) {
  const headers = Object.assign({}, req.headers);
  headers['x-forwarded-proto'] = 'https';
  const up = http.request({ host, port, method: req.method, path: req.url, headers }, (upRes) => {
    res.writeHead(upRes.statusCode || 502, upRes.headers);
    upRes.pipe(res);
  });
  up.on('error', (e) => {
    if (!res.headersSent) { res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' }); res.end('enroll unavailable: ' + e.message); }
    else res.destroy();
  });
  req.pipe(up);
}

function grant(res, dev, extraCookies, req) {
  const { page: pg, sess } = issuePair();
  const cookies = [
    `${C_PAGE}=${pg}; Path=/; HttpOnly; Secure; Max-Age=${Math.floor(TICKET_MS/1000)}`,
    `${C_SESS}=${sess}; Path=/; HttpOnly; Secure; Max-Age=${Math.floor(SESS_TTL/1000)}`,
  ];
  if (dev) {
    cookies.push(`${C_DEVICE}=${dev.id}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${DEVICE_TTL}`);
  }
  // 代签 DSH 自己的认证 cookie，通过 gate 的设备就不必再手工配 token
  if (req) {
    const dshCookie = makeDshSetCookie(req);
    if (dshCookie) cookies.push(dshCookie);
  }
  if (extraCookies) cookies.push(...extraCookies);
  res.writeHead(303, { location: "/", "set-cookie": cookies, "cache-control": "no-store" });
  res.end();
  return sess;
}

// 客户端是否已持有 DSH 自己的认证 cookie
function hasDshAuth(jars) {
  return Object.keys(jars).some((k) => k.startsWith("dsh-auth-"));
}

// ── 主服务 ────────────────────────────────────────────────────────────
const server = http.createServer(async (req, res) => {
  const ip = clientIp(req);
  const url = (req.url || '/').split('?')[0];
  const jars = parseCookies(req.headers.cookie);
  const isLocal = isLocalRequest(req);
  const devices = loadDevices();
  const dev = findDevice(jars[C_DEVICE]);
  // 客户端还挂着 dsh_temp 但服务端已经不认（到期，或 gate 重启过）→ 顺手把废票删掉，
  // 免得浏览器带着一个永远无效的临时凭证继续请求。
  const staleTemp = !!(jars[C_TEMP] && !checkTempToken(jars[C_TEMP]));
  const clearTempCookie = staleTemp
    ? { setCookie: C_TEMP + '=; Path=/; Max-Age=0; HttpOnly; Secure' }
    : null;

  // ── 请求上下文：算一次，日志和判定共用 ──
  const t0 = Date.now();
  const uaShort = String(req.headers['user-agent'] || '').slice(0, 150);
  const sessLive = (() => { const e = sessions.get(jars[C_SESS] || ''); return !!e && Date.now() <= e; })();
  const tempLive = (() => { const e = tempTokens.get(jars[C_TEMP] || ''); return !!e && Date.now() <= e; })();
  const aclTag = 'dev=' + (dev ? dev.label : '-') +
    ' sess=' + (sessLive ? 'y' : '-') +
    ' temp=' + (tempLive ? 'y' : '-') +
    ' auth=' + (hasDshAuth(jars) ? 'y' : '-') +
    ' local=' + (isLocal ? 'y' : '-') +
    ' stale=' + (staleTemp ? 'y' : '-');

  // 响应结束时落一行完整访问记录：带状态码和耗时，能区分"放行后被 dsh 拒"和"gate 自己拒"
  res.on('finish', () => {
    writeLog(ACCESS_LOG,
      stamp() + ' ' + ip + ' ' + req.method + ' ' + String(req.url || '').slice(0, 150) +
      ' -> ' + res.statusCode + ' ' + (Date.now() - t0) + 'ms | ' + aclTag +
      (req.__prompt ? ' | prompt="' + req.__prompt + '"' : '') +
      (req.headers.referer ? ' | ref="' + String(req.headers.referer).slice(0, 70) + '"' : '') +
      ' | ua="' + uaShort + '"');
  });

  // ═══ 首次登记（白名单为空） ═══
  if (req.method === 'POST' && url === '/__gate/register') {
      // 只在白名单为空（首次引导）时接受登记，否则知道密码就能永久加设备
      if (loadDevices().length > 0) {
        console.log('[gate] 拒绝 register: 白名单非空, from ' + ip);
        auditEvent('register', false, ip, req, 'reason=whitelist-not-empty');
        return sendPage(res, 403, { mode: 'blocked' });
      }
      if (globalLocked()) {
        auditEvent('register', false, ip, req, 'reason=GLOBAL-LOCKED');
        return sendPage(res, 429, { mode: 'register', message: '尝试次数过多，请稍后再试' });
      }
    let body;
    try { body = await readBody(req); } catch { res.writeHead(413).end(); return; }
    const sp = new URLSearchParams(body);
    const pwd = sp.get('password') || '';
    const label = (sp.get('label') || '').trim().slice(0, 40);

    const f = failures.get(ip) || { count: 0, since: Date.now() };
    if (f.count >= FAIL_LIMIT) { sendPage(res, 429, { mode: 'register', message: '尝试过多，请 10 分钟后再试' }); return; }
    if (!readCred()) { sendPage(res, 503, { mode: 'register', message: '本机尚未设置密码' }); return; }
    if (verifyInFlight.has(ip)) {
      auditEvent('register', false, ip, req, 'reason=IN-FLIGHT');
      sendPage(res, 429, { mode: 'register', message: '请求过于频繁，请稍后再试' });
      return;
    }
    verifyInFlight.add(ip);
    let regOk = false;
    try { regOk = await verifyPassword(pwd); } finally { verifyInFlight.delete(ip); }
    if (!regOk) {
      const rf = reserveAttempt(ip);
      auditEvent('register', false, ip, req, 'fail=' + rf.count + '/' + FAIL_LIMIT + (pwd ? '' : ' empty=1'));
      sendPage(res, 401, { mode: 'register', message: '密码错误' });
      return;
    }
    failures.delete(ip);
    const d = addDevice(label || ('device-' + new Date().toISOString().slice(0,10)), req.headers['user-agent']);
    console.log('[gate] 登记新设备: ' + d.id.slice(0,12) + '… (' + d.label + ') from ' + ip);
    auditEvent('register', true, ip, req, 'label=' + d.label + ' id=' + d.id.slice(0, 10) + '…');
    return grant(res, d, null, req);
  }

  // ═══ 本机入口 ═══
  if (req.method === 'POST' && url === '/__gate/local') {
      if (!isLocal) { sendPage(res, 403, { mode: 'blocked' }); return; }
      if (globalLocked()) { sendPage(res, 429, { mode: 'local', message: '尝试次数过多，请稍后再试' }); return; }
    if (!isLocal) { sendPage(res, 403, { mode: 'blocked' }); return; }
    let body;
    try { body = await readBody(req); } catch { res.writeHead(413).end(); return; }
    const pwd = new URLSearchParams(body).get('password') || '';
    const f = failures.get(ip) || { count: 0, since: Date.now() };
    if (f.count >= FAIL_LIMIT) { sendPage(res, 429, { mode: 'local', message: '尝试过多', dev: devices }); return; }
    if (!readCred()) { sendPage(res, 503, { mode: 'local', message: '尚未设置密码', dev: devices }); return; }
    if (verifyInFlight.has(ip)) {
      auditEvent('local', false, ip, req, 'reason=IN-FLIGHT');
      sendPage(res, 429, { mode: 'local', message: '请求过于频繁，请稍后再试', dev: devices });
      return;
    }
    verifyInFlight.add(ip);
    let locOk = false;
    try { locOk = await verifyPassword(pwd); } finally { verifyInFlight.delete(ip); }
    if (!locOk) {
      const lf = reserveAttempt(ip);
      auditEvent('local', false, ip, req, 'fail=' + lf.count + '/' + FAIL_LIMIT + (pwd ? '' : ' empty=1'));
      sendPage(res, 401, { mode: 'local', message: '密码错误', dev: devices });
      return;
    }
    failures.delete(ip);
    // 本机不强制设备 cookie，直接给会话
    // 并标记成"本机会话"：补种逻辑绝不能把它换成某台已登记设备的 id
    const lsess = grant(res, null, null, req);
    if (lsess) localSessions.add(lsess);
    auditEvent('local', true, ip, req, 'note=本机会话，不发设备凭证');
    return;
  }

  // ═══ 设备绑定链接（一次性令牌，10 分钟有效） ═══
  // URL 里只出现随机 token，不是设备 id。用一次即失效。
  if (req.method === 'GET' && url === '/__gate/bind') {
    const token = new URLSearchParams((req.url.split('?')[1] || '')).get('t') || '';
    const r = consumeBindToken(token);
    if (r.error) {
      const msg = r.error === 'used' ? '该链接已使用过'
        : r.error === 'expired' ? '该链接已过期'
        : '链接无效';
      auditEvent('bind', false, ip, req, 'reason=' + r.error);
      return sendPage(res, 404, { mode: 'blocked', message: msg });
    }
    console.log('[gate] 绑定链接已消费: ' + r.device.label + ' from ' + ip);
    auditEvent('bind', true, ip, req, 'device=' + r.device.label);
    return grant(res, r.device, null, req);
  }

  // ═══ 临时通行：三个临时密码换一段限时通行 ═══
  // 页面上的「临时白名单入口」表单 POST 到这里。此分支缺失时提交会掉进"其余请求"分支，
  // 浏览器收到纯文本 `gate: forbidden`（403），看起来像"校验成功却被拒"。
  if (req.method === 'POST' && url === '/__gate/temp') {
    let body;
    try { body = await readBody(req); } catch { res.writeHead(413).end(); return; }
    const sp = new URLSearchParams(body);
    const inputs = [sp.get('p1') || '', sp.get('p2') || '', sp.get('p3') || ''];

    if (globalLocked()) {
      auditEvent('temp', false, ip, req, 'reason=GLOBAL-LOCKED');
      return sendPage(res, 429, { mode: 'blocked', message: '尝试次数过多，请稍后再试' });
    }
    const f2 = failures.get(ip) || { count: 0, since: Date.now() };
    if (f2.count >= FAIL_LIMIT) {
      auditEvent('temp', false, ip, req, 'reason=IP-LOCKED count=' + f2.count);
      return sendPage(res, 429, { mode: 'blocked', message: '尝试次数过多，请 10 分钟后再试' });
    }
    if (loadTempPasswords().length !== 3) {
      auditEvent('temp', false, ip, req, 'reason=no-temp-passwords');
      return sendPage(res, 503, { mode: 'blocked', message: '本机尚未设置三个临时密码' });
    }
    if (verifyInFlight.has(ip)) {
      auditEvent('temp', false, ip, req, 'reason=IN-FLIGHT');
      return sendPage(res, 429, { mode: 'blocked', message: '请求过于频繁，请稍后再试' });
    }
    verifyInFlight.add(ip);
    let tempOk = false;
    try { tempOk = await verifyTempTriple(inputs); } finally { verifyInFlight.delete(ip); }
    if (!tempOk) {
      reserveAttempt(ip);
      const blanks = inputs.filter((x) => !x).length;
      // 原文单独记入 gate-temp-attempts.log（加密），不含任何判定结果
      logTempAttempt(ip, req, inputs, f2.count);
      console.log('[gate] 临时通行失败 from ' + ip + ' (第 ' + f2.count + ' 次)');
      auditEvent('temp', false, ip, req,
        'fail=' + f2.count + '/' + FAIL_LIMIT + ' blanks=' + blanks + '/3');
      return sendPage(res, 401, { mode: 'blocked', message: '密码不正确' });
    }
    failures.delete(ip);

    const tok = issueTempToken();
    console.log('[gate] 临时通行已发放 from ' + ip + '，' + Math.round(TEMP_TTL / 60000) + ' 分钟有效');
    auditEvent('temp', true, ip, req,
      'ttl=' + Math.round(TEMP_TTL / 60000) + 'min expires=' + new Date(Date.now() + TEMP_TTL).toISOString());
    // 只发 dsh_temp（限时）+ 一次性 page 票据，不发 dsh_gate_sess。
    // 给临时通行发 7 天的会话 cookie 会让限时变成事实上的永久登录（touchSession 还会滑动续期）。
    const pg = issuePageTicket();
    const ck = [
      `${C_PAGE}=${pg}; Path=/; HttpOnly; Secure; Max-Age=${Math.floor(TICKET_MS/1000)}`,
      `${C_TEMP}=${tok}; Path=/; HttpOnly; Secure; Max-Age=${Math.floor(TEMP_TTL/1000)}`,
    ];
    if (!hasDshAuth(jars)) { const dc = makeDshSetCookie(req); if (dc) ck.push(dc); }
    res.writeHead(303, { location: '/', 'set-cookie': ck, 'cache-control': 'no-store' });
    return res.end();
  }

  // ═══ 退出：清掉本浏览器持有的所有 gate 凭证 ═══
  // 只删请求者自己身上的 cookie，不动白名单里的设备记录。
  // 用于清掉历史遗留的共享/错误凭证（比如电脑上被"补种"过手机的设备 id）。
  if (url === '/__gate/logout') {
    // 必须持有有效凭证才执行：否则任意页面都能用 <img src="…/__gate/logout">
    // 把访问者的凭证清掉（CSRF 登出），而且无凭证时本来也没什么可清的。
    const allowed = (dev && (touchDevice(dev), true))
      || touchSession(jars[C_SESS] || '')
      || checkTempToken(jars[C_TEMP] || '');
    if (!allowed) {
      // 未授权时给出与其它拒绝路径一致的中性页面，不暴露任何实现细节
      return sendPage(res, 403, staleTemp
        ? { mode: 'blocked', message: '临时通行已到期，请重新输入三个临时密码' }
        : { mode: 'blocked' }, clearTempCookie);
    }
    const expire = (n) => `${n}=; Path=/; Max-Age=0; HttpOnly; Secure`;
    const names = [C_PAGE, C_SESS, C_DEVICE, C_TEMP];
    for (const k of Object.keys(jars)) if (k.startsWith('dsh-auth-')) names.push(k);
    // 票名只写本机日志，不呈现给请求方
    console.log('[gate] 清除凭证 from ' + ip + '：' + names.join(',') + ' | ua=' + String(req.headers['user-agent'] || '').slice(0, 55));
    res.writeHead(200, {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'set-cookie': names.map(expire),
    });
    return res.end('<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">' +
      '<meta name="viewport" content="width=device-width,initial-scale=1"><title>已退出</title></head>' +
      '<body style="font:15px/1.7 system-ui,-apple-system,\'Segoe UI\',sans-serif;padding:44px 24px;text-align:center;color:#1d1d1f;background:#f5f5f7">' +
      '<h1 style="font-size:18px;margin:0 0 10px">已退出</h1>' +
      '<p style="color:#86868b;margin:0">本浏览器保存的访问凭证已失效，可以关闭此页面。</p>' +
      '</body></html>');
  }

  // ═══ 主文档 ═══
  if (isDocumentRequest(req)) {
    // 已授权设备：直接放行
    if (dev) {
      touchDevice(dev);
      if (consumeTicket(jars[C_PAGE] || '')) {
        const extra = { 'set-cookie': `${C_PAGE}=; Path=/; Max-Age=0` };
        if (!hasDshAuth(jars)) {
          const dc = makeDshSetCookie(req);
          if (dc) extra['set-cookie'] = [extra['set-cookie'], dc];
        }
        return proxyHttp(req, res, extra);
      }
      // 没有 page 票据但有设备 → 补发
      const { page: pg, sess } = issuePair();
      res.writeHead(303, { location: '/', 'set-cookie': (() => { const _c = [`${C_PAGE}=${pg}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${Math.floor(TICKET_MS/1000)}`,
        `${C_SESS}=${sess}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${Math.floor(SESS_TTL/1000)}`,]; if (!hasDshAuth(jars)) { const _d = makeDshSetCookie(req); if (_d) _c.push(_d); } return _c; })(), 'cache-control': 'no-store' });
      return res.end();
    }
    // 兜底：会话有效但设备 cookie 丢了（ArkWeb 没存住）→ 说明这台设备刚通过验证，补种一次
    // 排除临时通行：临时通行本应 3 小时后失效，若在这里补种 dsh_device 就等于把它升级成
    // 180 天的永久设备，而且绑的是"最新一台"设备的 id，不是它自己。
    if (!checkTempToken(jars[C_TEMP] || '') && !localSessions.has(jars[C_SESS] || '') && touchSession(jars[C_SESS] || '') && devices.length > 0) {
      const newest = devices[devices.length - 1];
      console.log('[gate] 会话有效但缺设备 cookie，补种: ' + newest.label);
      touchDevice(newest);
      const { page: pg2, sess: sess2 } = issuePair();
      res.writeHead(303, { location: '/', 'set-cookie': (() => { const _c = [`${C_PAGE}=${pg2}; Path=/; HttpOnly; Secure; Max-Age=${Math.floor(TICKET_MS/1000)}`,
        `${C_SESS}=${sess2}; Path=/; HttpOnly; Secure; Max-Age=${Math.floor(SESS_TTL/1000)}`,
        `${C_DEVICE}=${newest.id}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${DEVICE_TTL}`,]; if (!hasDshAuth(jars)) { const _d = makeDshSetCookie(req); if (_d) _c.push(_d); } return _c; })(), 'cache-control': 'no-store' });
      return res.end();
    }
    // 有会话（本机刚登录过）也放行
    if (touchSession(jars[C_SESS] || '')) {
      if (consumeTicket(jars[C_PAGE] || '')) {
        const ex = { 'set-cookie': `${C_PAGE}=; Path=/; Max-Age=0` };
        if (!hasDshAuth(jars)) {
          const dcS = makeDshSetCookie(req);
          if (dcS) ex['set-cookie'] = [ex['set-cookie'], dcS];
        }
        return proxyHttp(req, res, ex);
      }
      const { page: pg, sess } = issuePair();
      res.writeHead(303, { location: '/', 'set-cookie': (() => { const _c = [`${C_PAGE}=${pg}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${Math.floor(TICKET_MS/1000)}`,
        `${C_SESS}=${sess}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${Math.floor(SESS_TTL/1000)}`,]; if (!hasDshAuth(jars)) { const _d = makeDshSetCookie(req); if (_d) _c.push(_d); } return _c; })(), 'cache-control': 'no-store' });
      return res.end();
    }
    // 临时通行有效 → 放行
    if (checkTempToken(jars[C_TEMP] || '')) {
      if (consumeTicket(jars[C_PAGE] || '')) {
        const exT = { 'set-cookie': `${C_PAGE}=; Path=/; Max-Age=0` };
        if (!hasDshAuth(jars)) {
          const dcT = makeDshSetCookie(req);
          if (dcT) exT['set-cookie'] = [exT['set-cookie'], dcT];
        }
        // 临时通行到期那一刻，让浏览器自己重新加载首页 → 落回登录门。
        // Refresh 只作用于这个页面本身，不会碰 dsh 里正在跑的任务（那些在 3080 进程里，
        // 与前端连接无关）。
        const expAt = tempTokens.get(jars[C_TEMP] || '');
        const refreshHdr = expAt
          ? { refresh: String(Math.max(1, Math.floor((expAt - Date.now()) / 1000))) }
          : null;
        return proxyHttp(req, res, exT, refreshHdr);
      }
      const pg3 = issuePageTicket();
      const ck_t = [
        `${C_PAGE}=${pg3}; Path=/; HttpOnly; Secure; Max-Age=${Math.floor(TICKET_MS/1000)}`,
      ];
      if (!hasDshAuth(jars)) { const dc_t = makeDshSetCookie(req); if (dc_t) ck_t.push(dc_t); }
      res.writeHead(303, { location: '/', 'set-cookie': ck_t, 'cache-control': 'no-store' });
      return res.end();
    }
    // 本机 → 本机入口（优先，方便在电脑上管理）
    if (isLocal) return sendPage(res, 401, { mode: 'local', dev: devices });
    // 白名单为空 → 引导登记
    if (devices.length === 0) return sendPage(res, 401, { mode: 'register' });
    // 其他 → 拒绝
    // 带着已失效的临时票过来的，说明是临时通行到期，给一句明确的话，别让人以为是密码错了
    return sendPage(res, 403, staleTemp
      ? { mode: 'blocked', message: '临时通行已到期，请重新输入三个临时密码' }
      : { mode: 'blocked' }, clearTempCookie);
  }

  // ═══ 其余请求 ═══
  const hasAccess = (dev && (touchDevice(dev), true))
    || touchSession(jars[C_SESS] || '')
    || checkTempToken(jars[C_TEMP] || '');
  if (!hasAccess) {
    const ctl = { 'cache-control': 'no-store' };
    if (staleTemp) ctl['set-cookie'] = C_TEMP + '=; Path=/; Max-Age=0; HttpOnly; Secure';
    if (url.startsWith('/api')) {
      res.writeHead(401, Object.assign({ 'content-type': 'application/json' }, ctl));
      return res.end('{"error":"gate: device not authorized"}');
    }
    res.writeHead(403, Object.assign({ 'content-type': 'text/plain; charset=utf-8' }, ctl));
    return res.end('gate: forbidden\n');
  }
  proxyHttp(req, res);
});

// ── WebSocket 代理：DSH 的 /api/remote.mux 走这里 ──────────────────────
server.on('upgrade', (req, clientSocket, head) => {
  const jars = parseCookies(req.headers.cookie);
  const dev = findDevice(jars[C_DEVICE]);
  const ok = (dev && (touchDevice(dev), true))
    || touchSession(jars[C_SESS] || '')
    || checkTempToken(jars[C_TEMP] || '');
  if (!ok) {
    clientSocket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
    clientSocket.destroy();
    return;
  }
  const headers = Object.assign({}, req.headers);
  if (headers.cookie) {
    const kept = headers.cookie.split(';')
      .filter((c) => { const n = c.trim();
        return !n.startsWith(C_PAGE + '=') && !n.startsWith(C_SESS + '=') && !n.startsWith(C_DEVICE + '=') && !n.startsWith(C_TEMP + '=') && !n.startsWith(C_TEMP + '='); })
      .join(';').trim();
    if (kept) headers.cookie = kept; else delete headers.cookie;
  }
  headers['x-forwarded-proto'] = 'https';
  applyUpstreamRewrite(headers);
  const upSocket = net.connect(UP_PORT, UP_HOST, () => {
    let raw = `${req.method} ${req.url} HTTP/1.1\r\n`;
    for (const [k, v] of Object.entries(headers)) {
      if (Array.isArray(v)) for (const one of v) raw += `${k}: ${one}\r\n`;
      else raw += `${k}: ${v}\r\n`;
    }
    raw += '\r\n';
    upSocket.write(raw);
    if (head && head.length) upSocket.write(head);
    clientSocket.pipe(upSocket);
    upSocket.pipe(clientSocket);
  });
  upSocket.on('error', () => { try { clientSocket.destroy(); } catch { } });
  clientSocket.on('error', () => { try { upSocket.destroy(); } catch { } });
  clientSocket.on('close', () => { try { upSocket.destroy(); } catch { } });
  upSocket.on('close', () => { try { clientSocket.destroy(); } catch { } });
});

// ── CLI ───────────────────────────────────────────────────────────────
if (process.argv.includes('--set-temp-passwords')) {
  setTempPasswordsInteractive();
} else if (process.argv.includes('--set-password')) {
  setPasswordInteractive();
} else if (process.argv.includes('--list-devices')) {
  const list = loadDevices();
  if (!list.length) console.log('没有已登记的设备');
  else list.forEach((d, i) => console.log(`${i+1}. ${d.label}  id=${d.id.slice(0,14)}…  created=${d.createdAt}  lastSeen=${d.lastSeen}`));
  process.exit(0);
} else if (process.argv.includes('--add-device')) {
  const label = arg('add-device', 'device');
  const d = addDevice(label, '');
  const tok = issueBindToken(d.id);
  const host = arg('host', '');
  console.log('已添加设备: ' + d.label);
  console.log('');
  console.log('在目标设备上打开以下链接完成绑定：');
  console.log('  https://' + host + '/__gate/bind?t=' + tok);
  console.log('');
  console.log('该链接 10 分钟内有效，且只能使用一次。');
  console.log('设备 id（内部用，不要外传）: ' + d.id.slice(0, 12) + '…');
  process.exit(0);
} else if (process.argv.includes('--remove-device')) {
  const id = arg('remove-device', '');
  // 空字符串会让 startsWith('') 恒为 true，等于把整张白名单删光。
  // 这个坑很隐蔽：命令看起来成功了，输出「删除 N 台，剩 0 台」。
  if (!id) {
    console.error('需要设备 id 前缀。先用 --list-devices 看，再填前几位。');
    console.error('想把白名单清空，请用 --reset-devices（那条是故意清空的）。');
    process.exit(1);
  }
  const list = loadDevices();
  const kept = list.filter((d) => !d.id.startsWith(id));
  if (kept.length === list.length) {
    console.error('没有设备的 id 以 "' + id + '" 开头，白名单未改动。');
    process.exit(1);
  }
  saveDevices(kept);
  console.log(`删除 ${list.length - kept.length} 台，剩 ${kept.length} 台`);
  process.exit(0);
} else if (process.argv.includes('--reset-devices')) {
  saveDevices([]);
  console.log('白名单已清空（下次访问会进入登记引导）');
  process.exit(0);
} else if (process.argv.includes('--decrypt-attempts')) {
  // 解密查看临时密码录入记录。密钥取自 gate-attempt.key，仅本机可读。
  if (!fs.existsSync(TEMP_ATTEMPT_LOG)) {
    console.log('尚无记录文件：' + TEMP_ATTEMPT_LOG);
    process.exit(0);
  }
  if (!fs.existsSync(TEMP_ATTEMPT_KEY)) {
    console.error('找不到密钥 ' + TEMP_ATTEMPT_KEY + '，无法解密历史记录。');
    process.exit(1);
  }
  // 直接写 stdout：本命令输出是给人读的多行文本，不需要时间戳前缀
  const w = (s) => process.stdout.write(s + '\n');
  const raw = fs.readFileSync(TEMP_ATTEMPT_LOG, 'utf8').split(/\r?\n/);
  let okCount = 0, failCount = 0;
  for (const ln of raw) {
    const t = ln.trim();
    if (!t) continue;
    if (t.startsWith('#')) { w(t); continue; }
    try { w(openAttempt(t)); okCount++; }
    catch { w('[解密失败，可能密钥已更换] ' + t.slice(0, 16) + '…'); failCount++; }
  }
  w('');
  w('解密 ' + okCount + ' 条' + (failCount ? '，失败 ' + failCount + ' 条' : ''));
  process.exit(0);
} else {
  const cred = readCred();
  const list = loadDevices();
  server.listen(PORT, '127.0.0.1', () => {
    console.log('DSH Gate v4 —— 设备 Cookie 白名单');
    console.log('  监听    : 127.0.0.1:' + PORT);
    console.log('  上游    : http://' + UP_HOST + ':' + UP_PORT);
    console.log('  模式    : ' + (FORWARD_HOST
      ? '无域名（转发时统一 Host=' + FORWARD_HOST + '，不需要 DSH trustedHosts）'
      : '私有域名（保留原始 Host，需要在 DSH trustedHosts 里放行该域名）'));
    console.log('  会话 TTL: ' + (SESS_TTL/1000) + ' 秒');
    console.log('  设备 cookie: ' + (DEVICE_TTL/86400) + ' 天');
    console.log('  密码    : ' + (cred ? '已设置' : '⚠ 未设置，运行 node gate.js --set-password'));
    console.log('  已登记  : ' + list.length + ' 台' + (list.length ? '  (' + list.map(d=>d.label).join(', ') + ')' : ''));
    console.log('  临时密码: ' + (loadTempPasswords().length === 3 ? '已设置（3 个，换 ' + Math.round(TEMP_TTL / 60000) + ' 分钟通行）' : '未设置'));
    if (list.length === 0) console.log('            （白名单为空：下次任何设备访问都会进入登记引导）');
    console.log('  访问日志: ' + ACCESS_LOG);
    console.log('  认证审计: ' + AUDIT_LOG);
    console.log('  录入原文: ' + TEMP_ATTEMPT_LOG + '  (AES-256-GCM 加密，查看用 --decrypt-attempts)');
    console.log('  录入密钥: ' + TEMP_ATTEMPT_KEY + '  (0o600，丢失则历史记录不可还原)');
  });
}
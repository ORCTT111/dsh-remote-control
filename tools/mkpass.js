'use strict';
/**
 * 密码工具：生成 / 写入 scrypt 哈希。
 * 不依赖任何第三方库，只碰 gate/ 下的两个 json。
 *
 *   node mkpass.js gen                          → 输出一组随机密码（JSON）
 *   node mkpass.js set-master <密码>            → 写入 gate-password.json
 *   node mkpass.js set-temp <p1> <p2> <p3>      → 写入 gate-temp-passwords.json
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const GATE = path.join(__dirname, '..', 'gate');

function hashPassword(p) {
  const salt = crypto.randomBytes(16);
  return {
    v: 1,
    alg: 'scrypt',
    salt: salt.toString('base64'),
    hash: crypto.scryptSync(p, salt, 32).toString('base64'),
  };
}

// 去掉了容易看混的 0/O/1/l/I
const ALPHABET = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function gen(n) {
  const bytes = crypto.randomBytes(n * 2);
  let out = '';
  for (let i = 0; out.length < n && i < bytes.length; i++) {
    if (bytes[i] < 248) out += ALPHABET[bytes[i] % ALPHABET.length]; // 248 = 62*4，拒绝采样避免偏置
  }
  return out.length === n ? out : gen(n);
}

const args = process.argv.slice(2);
const mode = args[0];

if (mode === 'gen') {
  const master = gen(16);
  const temp = [gen(12), gen(12), gen(12)];
  console.log(JSON.stringify({ master, temp }, null, 2));
} else if (mode === 'set-master') {
  const pw = args[1];
  if (!pw || pw.length < 6) { console.error('主密码至少 6 位'); process.exit(1); }
  fs.mkdirSync(GATE, { recursive: true });
  fs.writeFileSync(path.join(GATE, 'gate-password.json'), JSON.stringify(hashPassword(pw), null, 2), { mode: 0o600 });
  console.log('主密码已写入 gate/gate-password.json');
} else if (mode === 'set-temp') {
  const list = args.slice(1, 4);
  if (list.length !== 3 || list.some((x) => !x) || new Set(list).size !== 3) {
    console.error('需要三个互不相同的临时密码'); process.exit(1);
  }
  fs.mkdirSync(GATE, { recursive: true });
  fs.writeFileSync(path.join(GATE, 'gate-temp-passwords.json'),
    JSON.stringify({ v: 1, passwords: list.map(hashPassword) }, null, 2), { mode: 0o600 });
  console.log('三个临时密码已写入 gate/gate-temp-passwords.json');
} else {
  console.log('用法：');
  console.log('  node mkpass.js gen');
  console.log('  node mkpass.js set-master <密码>');
  console.log('  node mkpass.js set-temp <p1> <p2> <p3>');
}
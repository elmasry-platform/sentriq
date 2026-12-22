// Prints the current 6-digit TOTP code for a base32 secret, for the AAL2 HTTP probe.
// Usage: node scripts/totp_code.mjs <base32-secret>
import crypto from 'node:crypto';
const secret = process.argv[2];
if (!secret) { console.error('usage: totp_code.mjs <base32-secret>'); process.exit(2); }
const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
let bits = '';
for (const ch of secret.replace(/=+$/, '').toUpperCase()) {
  const v = A.indexOf(ch);
  if (v < 0) { console.error('bad base32'); process.exit(2); }
  bits += v.toString(2).padStart(5, '0');
}
const key = Buffer.from(bits.match(/.{8}/g).map(b => parseInt(b, 2)));
const counter = Math.floor(Date.now() / 1000 / 30);
const msg = Buffer.alloc(8);
msg.writeUInt32BE(Math.floor(counter / 2 ** 32), 0);
msg.writeUInt32BE(counter >>> 0, 4);
const h = crypto.createHmac('sha1', key).update(msg).digest();
const o = h[h.length - 1] & 0xf;
const n = ((h[o] & 0x7f) << 24 | h[o + 1] << 16 | h[o + 2] << 8 | h[o + 3]) % 1e6;
process.stdout.write(String(n).padStart(6, '0'));

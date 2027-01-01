// Makes an account in Vaultwarden as its web page does: the server never sees the password.
//   VAULT_PW=... node register.mjs https://localhost:55481 tester@example.com
import { pbkdf2Sync, createHmac, createCipheriv, randomBytes, generateKeyPairSync } from 'node:crypto';

const [url, email] = process.argv.slice(2);
const password = process.env.VAULT_PW;
const iterations = 600000;
const master = pbkdf2Sync(password, email, iterations, 32, 'sha256');
const expand = (info) => createHmac('sha256', master).update(info).update(Buffer.from([1])).digest();
function seal(data, enc, mac) {
  const iv = randomBytes(16);
  const c = createCipheriv('aes-256-cbc', enc, iv);
  const text = Buffer.concat([c.update(data), c.final()]);
  return `2.${iv.toString('base64')}|${text.toString('base64')}|${createHmac('sha256', mac).update(iv).update(text).digest('base64')}`;
}
const userKey = randomBytes(64);
const { publicKey, privateKey } = generateKeyPairSync('rsa', {
  modulusLength: 2048, publicKeyEncoding: { type: 'spki', format: 'der' }, privateKeyEncoding: { type: 'pkcs8', format: 'der' },
});
async function post(path, body) {
  const res = await fetch(url + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  if (!res.ok) {
    console.error(path, res.status, (await res.text()).slice(0, 300));
    process.exit(1);
  }
  return res.text();
}
// Without a mail server of its own, Vaultwarden answers with the token that the mail would hold.
const emailVerificationToken = await post('/identity/accounts/register/send-verification-email', { email, name: 'Tester' });
await post('/identity/accounts/register/finish', {
  email, emailVerificationToken, kdf: 0, kdfIterations: iterations,
  masterPasswordHash: pbkdf2Sync(master, password, 1, 32, 'sha256').toString('base64'),
  userSymmetricKey: seal(userKey, expand('enc'), expand('mac')),
  userAsymmetricKeys: { publicKey: publicKey.toString('base64'), encryptedPrivateKey: seal(privateKey, userKey.subarray(0, 32), userKey.subarray(32)) },
});

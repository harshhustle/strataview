const crypto = require('crypto');

const LEGACY_KEY = Buffer.from('0123456789abcdef');

function hashPassword(password) {
  return crypto.createHash('sha1').update(password).digest('hex'); // expect: R15
}

function hashPasswordV2(password, salt) {
  return crypto.pbkdf2Sync(password, salt, 1000, 64, 'sha512'); // expect: R17
}

function hashPasswordV3(password, salt) {
  return crypto.pbkdf2Sync(password, salt, 310000, 64, 'sha512');
}

function encryptLegacy(data) {
  const c = crypto.createCipheriv('aes-128-ecb', LEGACY_KEY, null); // expect: R15, R21
  return Buffer.concat([c.update(data), c.final()]);
}

function encryptFixedIv(data, key) {
  const c = crypto.createCipheriv('aes-256-cbc', key, Buffer.alloc(16, 0)); // expect: R15
  return Buffer.concat([c.update(data), c.final()]);
}

function encrypt(data, key) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  return Buffer.concat([iv, c.update(data), c.final(), c.getAuthTag()]);
}

function encryptOld(data, password) {
  const c = crypto.createCipher('des', password); // expect: R15
  return Buffer.concat([c.update(data), c.final()]);
}

function signingKeys() {
  const weak = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 }); // expect: R16
  const strong = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
  return { weak, strong };
}

function contentId(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

module.exports = { hashPassword, hashPasswordV2, hashPasswordV3, encryptLegacy, encryptFixedIv, encrypt, encryptOld, signingKeys, contentId };

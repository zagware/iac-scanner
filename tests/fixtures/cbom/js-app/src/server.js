'use strict';
// Fixture for the Zagware CBOM JS/TS detector. No real key material.
const crypto = require('crypto');
const https = require('node:https');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

function legacyDigest(data) {
  return crypto.createHash('md5').update(data).digest('hex');
}

function encryptLegacy(key, data) {
  const cipher = crypto.createCipheriv('aes-128-ecb', key, null);
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });

const agent = new https.Agent({ minVersion: 'TLSv1', maxVersion: 'TLSv1.3' });

function issue(user) {
  return jwt.sign({ sub: user }, process.env.JWT_SECRET);
}

function check(token) {
  return jwt.verify(token, publicKey, { algorithms: ['RS256', 'none'] });
}

async function hashPassword(pw) {
  return bcrypt.hash(pw, 12);
}

// Not crypto: crypto.createHash('sha1') in a comment, a regex and a template.
const pattern = /createHash\('md5'\)/;
const doc = `crypto.createHash('sha1') ${pattern}`;
const version = { minVersion: '1.2.3' };
module.exports = { legacyDigest, encryptLegacy, agent, issue, check, hashPassword, doc, version };

const https = require('https');
const tls = require('tls');
const jwt = require('jsonwebtoken');

function fetchPartner(url) {
  return https.get(url, { rejectUnauthorized: false }); // expect: R19
}

function fetchInternal(url) {
  return https.get(url, { ca: process.env.INTERNAL_CA });
}

function legacyFeed(host) {
  return tls.connect({ host, port: 8443, minVersion: 'TLSv1' }); // expect: R19
}

function modernFeed(host) {
  return tls.connect({ host, port: 8443, minVersion: 'TLSv1.2' });
}

function mirror(host) {
  return tls.connect({ host, port: 443, checkServerIdentity: () => undefined }); // expect: R19
}

function partnerClaims(token) {
  return jwt.decode(token); // expect: R18
}

module.exports = { fetchPartner, fetchInternal, legacyFeed, modernFeed, mirror, partnerClaims };

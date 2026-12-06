const crypto = require('crypto');

function makeToken() {
  return crypto.randomBytes(32).toString('hex');
}

module.exports = { makeToken };

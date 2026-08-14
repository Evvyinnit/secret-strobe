var crypto = require('crypto');
var entropy = require('./entropy');

var secureAlloc = function (length) {
  if (length === 0) return Buffer.alloc(0);
  var buf = Buffer.alloc(length);
  for (var i = 0; i < length; i += 64) {
    var block = crypto.randomBytes(Math.min(64, length - i));
    block.copy(buf, i);
  }
  return buf;
};

function Secret(value, options) {
  options = options || {};
  if (!Buffer.isBuffer(value) && typeof value !== 'string') {
    throw new TypeError('Secret value must be a string or Buffer');
  }
  if (options.ttl != null && typeof options.ttl !== 'number') {
    throw new TypeError('ttl must be a number');
  }
  if (options.maxAge != null && typeof options.maxAge !== 'number') {
    throw new TypeError('maxAge must be a number');
  }

  var encoding = options.encoding || 'utf8';
  this.encoding = encoding;
  this.ttl = options.ttl || 0;
  this.maxAge = options.maxAge || this.ttl || 0;
  this.wipeOnRead = !!options.wipeOnRead;
  this.createdAt = Date.now();

  if (Buffer.isBuffer(value)) {
    this.length = value.length;
    this.buffer = Buffer.alloc(this.length);
    value.copy(this.buffer);
  } else {
    this.length = Buffer.byteLength(value, encoding);
    this.buffer = secureAlloc(this.length);
    Buffer.from(value, encoding).copy(this.buffer);
  }

  this.wiped = false;
  this.entropy = entropy.shannon(this.buffer);

  if (this.ttl > 0) {
    this._ttlTimer = setTimeout(this.wipe.bind(this), this.ttl);
    if (this._ttlTimer.unref) this._ttlTimer.unref();
  }
}

Secret.prototype.read = function () {
  if (this.wiped) {
    throw new Error('Secret has already been wiped');
  }
  if (this.expired()) {
    this.wipe();
    throw new Error('Secret has expired');
  }
  var value = this.buffer.toString(this.encoding);
  if (this.wipeOnRead) {
    this.wipe();
  }
  return value;
};

Secret.prototype.toString = Secret.prototype.read;

Secret.prototype.expired = function () {
  if (this.wiped) return true;
  if (this.ttl <= 0 && this.maxAge <= 0) return false;
  var limit = this.maxAge > 0 ? this.maxAge : this.ttl;
  return Date.now() - this.createdAt >= limit;
};

Secret.prototype.wipe = function () {
  if (this.wiped) return;
  this.buffer.fill(0);
  this.buffer = Buffer.alloc(0);
  this.length = 0;
  this.wiped = true;
  this.entropy = 0;
  if (this._ttlTimer) {
    clearTimeout(this._ttlTimer);
    this._ttlTimer = null;
  }
};

Secret.prototype.redact = function () {
  if (this.wiped) return '<wiped>';
  if (this.length <= 4) return '****';
  return this.buffer.toString(this.encoding, 0, 2) + '****' + this.length + ' chars';
};

Secret.prototype.destroy = Secret.prototype.wipe;

module.exports = Secret;
module.exports.default = Secret;
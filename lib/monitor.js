var v8 = require('v8');
var fs = require('fs');
var os = require('os');
var path = require('path');
var entropy = require('./entropy');

var DEFAULT_OPTIONS = {
  interval: 30000,
  maxAge: 0,
  minLength: 12,
  entropyThreshold: 4.5,
  heapScan: false,
  heapScanInterval: 0
};

function Monitor(options) {
  options = options || {};
  this.interval = options.interval || DEFAULT_OPTIONS.interval;
  this.maxAge = options.maxAge || DEFAULT_OPTIONS.maxAge;
  this.minLength = options.minLength || DEFAULT_OPTIONS.minLength;
  this.entropyThreshold = options.entropyThreshold || DEFAULT_OPTIONS.entropyThreshold;
  this.heapScan = options.heapScan || DEFAULT_OPTIONS.heapScan;
  this.heapScanInterval = options.heapScanInterval || DEFAULT_OPTIONS.heapScanInterval;
  this.secrets = new Set();
  this.listeners = { alert: [], warn: [], start: [], stop: [] };
  this._timer = null;
  this._heapTimer = null;
  this._running = false;
  this._heapInProgress = false;
}

Monitor.prototype.on = function (event, fn) {
  if (typeof fn !== 'function') {
    throw new TypeError('listener must be a function');
  }
  if (!this.listeners[event]) {
    this.listeners[event] = [];
  }
  this.listeners[event].push(fn);
  return this;
};

Monitor.prototype.emit = function (event) {
  var args = Array.prototype.slice.call(arguments, 1);
  var list = this.listeners[event] || [];
  for (var i = 0; i < list.length; i++) {
    list[i].apply(null, args);
  }
};

Monitor.prototype.observe = function (secret) {
  if (this.secrets.has(secret)) return;
  this.secrets.add(secret);
  if (this._running) {
    this.schedule(secret);
  }
};

Monitor.prototype.release = function (secret) {
  if (this.secrets.has(secret)) {
    this.secrets.delete(secret);
  }
  if (secret._ageTimer) {
    clearTimeout(secret._ageTimer);
    secret._ageTimer = null;
  }
};

Monitor.prototype.schedule = function (secret) {
  var self = this;
  var limit = secret.maxAge > 0 ? secret.maxAge : this.maxAge > 0 ? this.maxAge : secret.ttl;
  if (limit <= 0) return;
  var wait = Math.max(0, limit - (Date.now() - secret.createdAt));
  secret._ageTimer = setTimeout(function () {
    if (!self.secrets.has(secret)) return;
    if (secret.wiped) {
      self.release(secret);
      return;
    }
    self.emit('alert', secret, secret.redact());
    if (secret.ttl > 0 && !secret.wiped) {
      secret.wipe();
    }
    self.release(secret);
  }, wait);
  if (secret._ageTimer.unref) secret._ageTimer.unref();
};

Monitor.prototype.start = function () {
  if (this._running) return this;
  var self = this;
  this._running = true;
  this.secrets.forEach(function (secret) {
    self.schedule(secret);
  });
  if (this.interval > 0) {
    this._timer = setInterval(function () {
      self.tick();
    }, this.interval);
    if (this._timer.unref) this._timer.unref();
  }
  if (this.heapScan && this.heapScanInterval > 0) {
    this._heapTimer = setInterval(function () {
      self.scanHeap();
    }, this.heapScanInterval);
    if (this._heapTimer.unref) this._heapTimer.unref();
  }
  this.emit('start');
  return this;
};

Monitor.prototype.stop = function () {
  this._running = false;
  if (this._timer) {
    clearInterval(this._timer);
    this._timer = null;
  }
  if (this._heapTimer) {
    clearInterval(this._heapTimer);
    this._heapTimer = null;
  }
  this.secrets.forEach(function (secret) {
    if (secret._ageTimer) {
      clearTimeout(secret._ageTimer);
      secret._ageTimer = null;
    }
  });
  this.emit('stop');
  return this;
};

Monitor.prototype.tick = function () {
  var self = this;
  this.secrets.forEach(function (secret) {
    if (secret.wiped) {
      self.release(secret);
      return;
    }
    var limit = secret.maxAge > 0 ? secret.maxAge : self.maxAge > 0 ? self.maxAge : secret.ttl;
    if (limit > 0 && Date.now() - secret.createdAt >= limit) {
      self.emit('alert', secret, secret.redact());
      if (secret.ttl > 0 && !secret.wiped) {
        secret.wipe();
      }
      self.release(secret);
    } else if (secret.entropy >= self.entropyThreshold && secret.length >= self.minLength) {
      self.emit('warn', secret, secret.redact());
    }
  });
};

Monitor.prototype.scanHeap = function () {
  if (this._heapInProgress) return;
  var self = this;
  this._heapInProgress = true;
  var file = path.join(os.tmpdir(), 'secret-strobe-' + Date.now() + '-' + Math.random().toString(36).slice(2) + '.heapsnapshot');
  try {
    v8.writeHeapSnapshot(file);
    var text = fs.readFileSync(file, 'utf8');
    var data = JSON.parse(text);
    var all = data.strings || [];
    var strings = [];
    var maxSamples = 2000;
    for (var i = 0; i < all.length && strings.length < 20; i++) {
      var name = all[i];
      if (typeof name !== 'string' || name.length < this.minLength || name.length > 1024) continue;
      if (--maxSamples < 0) break;
      var ent = entropy.shannon(Buffer.from(name));
      if (ent >= this.entropyThreshold) {
        strings.push({
          length: name.length,
          entropy: ent,
          sample: name.slice(0, 6) + '***'
        });
      }
    }
    if (strings.length > 0) {
      this.emit('warn', null, {
        source: 'heap',
        count: strings.length,
        samples: strings
      });
    }
  } catch (err) {
    this.emit('warn', null, { source: 'heap', error: err.message });
  } finally {
    this._heapInProgress = false;
    try {
      fs.unlinkSync(file);
    } catch (e) {}
  }
};

module.exports = Monitor;
module.exports.default = Monitor;
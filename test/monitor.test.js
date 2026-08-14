var test = require('node:test');
var assert = require('node:assert');
var Monitor = require('../lib/monitor.js');
var Secret = require('../lib/secret.js');

test('monitor emits alert when a secret exceeds maxAge', function () {
  var monitor = new Monitor({ maxAge: 5 });
  var fired = false;
  monitor.on('alert', function (secret, redacted) {
    fired = true;
    assert.ok(secret instanceof Secret);
    assert.strictEqual(typeof redacted, 'string');
    secret.wipe();
  });
  var secret = new Secret('held-too-long', { maxAge: 5 });
  monitor.observe(secret);
  monitor.start();
  return new Promise(function (r) {
    setTimeout(function () {
      monitor.stop();
      assert.strictEqual(fired, true);
      r();
    }, 40);
  });
});

test('monitor warns on high-entropy values during tick', function () {
  var monitor = new Monitor({ interval: 10 });
  var warned = false;
  monitor.on('warn', function (secret, info) {
    warned = true;
  });
  var secret = new Secret('Kx9!rT2@zQ$mB#vN5wJ8&uF3^gY7');
  monitor.observe(secret);
  monitor.start();
  return new Promise(function (r) {
    setTimeout(function () {
      monitor.stop();
      secret.wipe();
      assert.strictEqual(warned, true);
      r();
    }, 30);
  });
});

test('monitor start/stop events fire', function () {
  var monitor = new Monitor();
  var events = [];
  monitor.on('start', function () { events.push('start'); });
  monitor.on('stop', function () { events.push('stop'); });
  monitor.start();
  monitor.stop();
  assert.deepStrictEqual(events, ['start', 'stop']);
});

test('monitor releases wiped secrets', function () {
  var monitor = new Monitor();
  var secret = new Secret('short');
  monitor.observe(secret);
  assert.strictEqual(monitor.secrets.size, 1);
  secret.wipe();
  monitor.release(secret);
  assert.strictEqual(monitor.secrets.size, 0);
});

test('observe is idempotent', function () {
  var monitor = new Monitor();
  var secret = new Secret('dup');
  monitor.observe(secret);
  monitor.observe(secret);
  assert.strictEqual(monitor.secrets.size, 1);
});

test('monitor global maxAge applies to secrets without one', function () {
  var monitor = new Monitor({ maxAge: 5, interval: 10 });
  var fired = false;
  monitor.on('alert', function (secret) {
    fired = true;
    secret.wipe();
  });
  var secret = new Secret('global-limit-check');
  monitor.observe(secret);
  secret.createdAt = Date.now() - 100;
  monitor.start();
  return new Promise(function (r) {
    setTimeout(function () {
      monitor.stop();
      assert.strictEqual(fired, true);
      r();
    }, 60);
  });
});

test('heap scan emits warnings for high-entropy strings', function () {
  var monitor = new Monitor({ heapScan: true, minLength: 6, entropyThreshold: 4 });
  var fired = false;
  monitor.on('warn', function (secret, info) {
    if (info && info.source === 'heap') fired = true;
  });
  var tok = 'sk_live_' + Math.random().toString(36).slice(2) + 'x9Qz7K2Lm4Np6R8t0V3wY5uB1';
  monitor.scanHeap();
  assert.strictEqual(fired, true);
});
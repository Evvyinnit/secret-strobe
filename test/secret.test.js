var test = require('node:test');
var assert = require('node:assert');
var strobe = require('../index.js');

test('stores and reads a value', function () {
  var s = strobe('hello-world');
  assert.strictEqual(s.read(), 'hello-world');
  assert.strictEqual(s.length, 'hello-world'.length);
  assert.ok(s.entropy > 0);
});

test('wipe zero-fills the buffer', function () {
  var s = strobe('super-secret-value');
  s.wipe();
  assert.strictEqual(s.wiped, true);
  assert.strictEqual(s.length, 0);
  assert.throws(function () { s.read(); }, /wiped/);
});

test('wipeOnRead destroys after read', function () {
  var s = strobe('once-only', { wipeOnRead: true });
  assert.strictEqual(s.read(), 'once-only');
  assert.strictEqual(s.wiped, true);
});

test('ttl auto-wipes after timeout', async function () {
  var s = strobe('expiring-secret', { ttl: 30 });
  await new Promise(function (r) { setTimeout(r, 60); });
  assert.strictEqual(s.wiped, true);
});

test('destroy is an alias for wipe', function () {
  var s = strobe('alias-check');
  s.destroy();
  assert.strictEqual(s.wiped, true);
});

test('accepts a Buffer and keeps the copy', function () {
  var src = Buffer.from('buffer-secret');
  var s = strobe(src);
  src.fill(0);
  assert.strictEqual(s.read(), 'buffer-secret');
});

test('expired reflects ttl', function () {
  var s = strobe('aging', { ttl: 10 });
  assert.strictEqual(s.expired(), false);
  return new Promise(function (r) {
    setTimeout(function () {
      assert.strictEqual(s.expired(), true);
      r();
    }, 25);
  });
});

test('throws on invalid input', function () {
  assert.throws(function () { strobe(123); }, TypeError);
  assert.throws(function () { strobe('x', { ttl: 'nope' }); }, TypeError);
});

test('redact hides the value', function () {
  var s = strobe('longer-secret-value');
  assert.strictEqual(s.redact(), 'lo****19 chars');
  assert.strictEqual(s.redact().indexOf('longer-secret'), -1);
});

test('redact of wiped secret', function () {
  var s = strobe('gone');
  s.wipe();
  assert.strictEqual(s.redact(), '<wiped>');
});
var test = require('node:test');
var assert = require('node:assert');
var entropy = require('../lib/entropy.js');

test('uniform bytes give high entropy', function () {
  var buf = Buffer.alloc(256);
  for (var i = 0; i < 256; i++) buf[i] = i;
  assert.ok(entropy.shannon(buf) > 7.9);
});

test('repeated bytes give low entropy', function () {
  var buf = Buffer.alloc(32, 65);
  assert.ok(entropy.shannon(buf) < 0.5);
});

test('empty buffer gives zero entropy', function () {
  assert.strictEqual(entropy.shannon(Buffer.alloc(0)), 0);
});
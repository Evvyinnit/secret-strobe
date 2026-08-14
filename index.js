var Secret = require('./lib/secret');
var Monitor = require('./lib/monitor');

var defaultMonitor = new Monitor();

function strobe(value, options) {
  var secret = new Secret(value, options);
  defaultMonitor.observe(secret);
  return secret;
}

strobe.Secret = Secret;
strobe.Monitor = Monitor;
strobe.createSecret = strobe;
strobe.monitor = defaultMonitor;
strobe.start = function (options) {
  if (options) {
    applyOptions(defaultMonitor, options);
  }
  defaultMonitor.start();
  return defaultMonitor;
};
strobe.stop = function () {
  defaultMonitor.stop();
  return defaultMonitor;
};

function applyOptions(monitor, options) {
  if (options.interval != null) monitor.interval = options.interval;
  if (options.maxAge != null) monitor.maxAge = options.maxAge;
  if (options.minLength != null) monitor.minLength = options.minLength;
  if (options.entropyThreshold != null) monitor.entropyThreshold = options.entropyThreshold;
  if (options.heapScan != null) monitor.heapScan = options.heapScan;
  if (options.heapScanInterval != null) monitor.heapScanInterval = options.heapScanInterval;
}

module.exports = strobe;
module.exports.default = strobe;
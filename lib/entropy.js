function shannon(bytes) {
  if (!bytes || bytes.length === 0) return 0;
  var counts = new Array(256).fill(0);
  for (var i = 0; i < bytes.length; i++) {
    counts[bytes[i]]++;
  }
  var total = bytes.length;
  var entropy = 0;
  for (var j = 0; j < 256; j++) {
    if (counts[j] === 0) continue;
    var p = counts[j] / total;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

module.exports = { shannon: shannon };
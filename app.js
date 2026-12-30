// Starts Ease Service. In cPanel this is the “Application startup file”. It is written in plain old JavaScript, so that an old Node.js can still say what is wrong.
var parts = process.versions.node.split('.').map(Number);
if (parts[0] < 22 || (parts[0] === 22 && parts[1] < 16)) {
  var words = 'Ease Service needs Node.js 22.16 or newer. This server runs ' + process.versions.node + '. Choose a newer version, then start it again.';
  console.error(words);
  var host = process.env.HOST || (process.env.RENDER === 'true' ? '0.0.0.0' : '127.0.0.1');
  require('http').createServer(function (request, response) { response.writeHead(503, { 'Content-Type': 'text/plain; charset=utf-8' }); response.end(words); }).listen(Number(process.env.PORT) || 8080, host);
} else {
  import('./ease.mjs').catch(function (error) { console.error(error); process.exit(1); });
}

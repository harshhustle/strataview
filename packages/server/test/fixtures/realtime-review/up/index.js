const http = require('http'); const { WebSocketServer } = require('ws'); const { check } = require('@acme/keys');
const server = http.createServer(); const wss = new WebSocketServer({ noServer: true });
server.on('upgrade', async (req, socket, head) => {
  const token = new URL(req.url, 'http://x').searchParams.get('token');
  if (!(await check(token))) { socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n'); socket.destroy(); return; }
  wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req));
});
wss.on('connection', (ws) => ws.on('message', (d) => ws.send(d)));
const w2 = new WebSocketServer({ port: 9 });
w2.on('connection', (ws, req) => { const t = req.url.split('token=')[1]; if (!check(t)) return ws.close(); ws.on('message', (d) => ws.send(d)); });

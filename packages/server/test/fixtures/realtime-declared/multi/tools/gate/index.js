const { WebSocketServer } = require('ws');

const wss = new WebSocketServer({ port: 9100, path: '/gate' });
wss.on('connection', (ws) => ws.send('open'));

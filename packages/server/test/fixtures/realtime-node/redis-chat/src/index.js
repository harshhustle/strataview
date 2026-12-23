const express = require('express');
const { WebSocketServer } = require('ws');
const { createClient } = require('redis');

const app = express();
const pub = createClient({ url: process.env.REDIS_URL });
const sub = pub.duplicate();
const wss = new WebSocketServer({ noServer: true });

const server = app.listen(3000);
server.on('upgrade', (req, socket, head) => {
  if (req.url === '/fanout') {
    wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req));
  }
});

wss.on('connection', (ws) => {
  ws.on('message', (data) => pub.publish('room-events', data));
});

sub.subscribe('room-events', (message) => {
  wss.clients.forEach((ws) => ws.send(message));
});

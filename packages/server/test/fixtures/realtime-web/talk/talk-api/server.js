const express = require('express');
const { createServer } = require('http');
const { Server } = require('socket.io');
const { WebSocketServer } = require('ws');
const mysql = require('mysql2/promise');

const app = express();
const http = createServer(app);
const db = mysql.createPool({ uri: process.env.DB_URL });
const io = new Server(http);
const prices = new WebSocketServer({ server: http, path: '/prices' });

app.get('/api/feed', (req, res) => {
  res.set('Content-Type', 'text/event-stream');
});

io.of('/room').on('connection', (socket) => {
  socket.on('say', async (msg) => {
    await db.query('INSERT INTO messages (body) VALUES (?)', [msg.text]);
    socket.broadcast.emit('said', { text: msg.text });
  });
  socket.on('typing', () => socket.broadcast.emit('is-typing'));
});

prices.on('connection', (ws) => {
  ws.on('message', (raw) => {
    const { symbol } = JSON.parse(raw);
    ws.send(JSON.stringify({ symbol, price: 1 }));
  });
});

http.listen(4000);

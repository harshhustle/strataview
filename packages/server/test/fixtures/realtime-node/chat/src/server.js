const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const jwt = require('jsonwebtoken');
const registerRooms = require('./handlers/rooms');
const { saveMessage } = require('./store');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

app.get('/health', (req, res) => res.json({ ok: true }));
app.post('/broadcast', (req, res) => {
  io.emit('notice', { text: req.body.text });
  res.status(202).end();
});

const chat = io.of('/chat');
chat.use((socket, next) => {
  try {
    socket.user = jwt.verify(socket.handshake.auth.token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
    next();
  } catch (e) {
    next(new Error('unauthorized'));
  }
});

chat.on('connection', (socket) => {
  socket.on('chat:send', async ({ room, text }, ack) => {
    await saveMessage(socket.user.id, room, text);
    chat.to(room).emit('chat:message', { room, text });
    ack();
  });
  socket.on('disconnect', () => clearInterval(timer));
  registerRooms(chat, socket);
  const timer = setInterval(() => {
    socket.emit('clock', Date.now());
  }, 1000);
});

io.on('connection', onVisitor);

function onVisitor(socket) {
  startHeartbeat(socket);
  socket.on('ping:visitor', () => socket.emit('pong:visitor'));
}

function startHeartbeat(socket) {
  setInterval(() => socket.emit('heartbeat'), 30000);
}

setInterval(() => {
  fetch('http://metrics/api/flush', { method: 'POST' });
}, 60000);

server.listen(3000);

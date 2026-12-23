const http = require('http').createServer(require('express')());
const { Server } = require('socket.io');
const jwt = require('jsonwebtoken');
const { authorize } = require('@acme/socket-auth');
const io = new Server(http);

// Asks for a name, checks nothing.
const names = io.of('/names');
names.use((socket, next) => {
  const username = socket.handshake.auth.username;
  if (!username) return next(new Error('invalid username'));
  socket.username = username;
  next();
});
names.on('connection', (socket) => socket.on('hello', (text) => names.emit('hello', text)));

// A rate limiter.
const tokenBucket = new Map();
const limited = io.of('/limited');
limited.use((socket, next) => {
  if (tokenBucket.get(socket.handshake.address) > 10) return next(new Error('rate limited'));
  next();
});
limited.on('connection', (socket) => socket.on('hello', (text) => limited.emit('hello', text)));

// Real checks: a token compared with a secret, a lookup, a helper that verifies, a packaged middleware.
const shared = io.of('/shared');
shared.use((socket, next) => (socket.handshake.auth.token === process.env.SOCKET_TOKEN ? next() : next(new Error('unauthorized'))));
shared.on('connection', (socket) => socket.on('hello', (text) => shared.emit('hello', text)));

const lookup = io.of('/lookup');
lookup.use(async (socket, next) => {
  const user = await findUserByToken(socket.handshake.auth.token);
  if (!user) return next(new Error('unauthorized'));
  socket.user = user;
  next();
});
lookup.on('connection', (socket) => socket.on('hello', (text) => lookup.emit('hello', text)));

const helper = io.of('/helper');
helper.use((socket, next) => {
  try {
    socket.user = decode(socket.handshake.auth.token);
    next();
  } catch (e) {
    next(e);
  }
});
const decode = (token) => jwt.verify(token, process.env.JWT_SECRET);
helper.on('connection', (socket) => socket.on('hello', (text) => helper.emit('hello', text)));

const packaged = io.of('/packaged');
packaged.use(authorize({ secret: process.env.JWT_SECRET }));
packaged.on('connection', (socket) => socket.on('hello', (text) => packaged.emit('hello', text)));
http.listen(3000);

const http = require('http').createServer(require('express')());
const { Server } = require('socket.io');
const io = new Server(http);
io.on('connection', (socket) => {
  const { nickname } = socket.handshake.auth;
  socket.join(nickname);
  socket.on('msg', (m) => io.emit('msg', m));
});
const tok = io.of('/tok');
tok.on('connection', (socket) => {
  const { token } = socket.handshake.auth;
  if (token !== process.env.TOKEN) return socket.disconnect(true);
  socket.on('msg', (m) => tok.emit('msg', m));
});
http.listen(3000);

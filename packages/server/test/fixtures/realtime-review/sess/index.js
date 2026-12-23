const app = require('express')();
const http = require('http').createServer(app);
const { Server } = require('socket.io');
const session = require('express-session');
const pg = require('pg');
const db = new pg.Pool();
const io = new Server(http);

// The pattern from the socket.io docs: loads a session, never turns anyone away.
const sessionMiddleware = session({ secret: process.env.SESSION_SECRET });
const wrap = (mw) => (socket, next) => mw(socket.request, {}, next);
io.use(wrap(sessionMiddleware));
io.on('connection', (s) => {
  s.on('order:cancel', async ({ id }) => {
    await db.query('DELETE FROM orders WHERE id=$1', [id]);
  });
});

// The same loader, then a check that does reject.
const staff = io.of('/staff');
staff.use(wrap(sessionMiddleware));
staff.use((socket, next) => {
  if (!socket.request.session.userId) return next(new Error('unauthorized'));
  next();
});
staff.on('connection', (s) => {
  s.on('refund', async ({ id }) => {
    await db.query('UPDATE orders SET refunded = true WHERE id=$1', [id]);
  });
});
http.listen(3000);

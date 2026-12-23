const express = require('express'); const { createServer } = require('http'); const { Server } = require('socket.io');
const session = require('express-session'); const passport = require('passport'); const jwt = require('jsonwebtoken');
const { RateLimiterMemory } = require('rate-limiter-flexible');
const { gate } = require('./gate');
const app = express(); const server = createServer(app);
const sessionMiddleware = session({ secret: 'x' });
const io = new Server(server);
function onlyForHandshake(middleware) {
  return (req, res, next) => {
    const isHandshake = req._query.sid === undefined;
    if (isHandshake) { middleware(req, res, next); } else { next(); }
  };
}
io.engine.use(onlyForHandshake(sessionMiddleware));
io.engine.use(onlyForHandshake(passport.session()));
io.engine.use(onlyForHandshake((req, res, next) => { if (req.user) { next(); } else { res.writeHead(401); res.end(); } }));
io.on('connection', (socket) => { socket.on('whoami', (cb) => cb(socket.request.user.username)); });

const io2 = new Server(3001);
io2.engine.use(sessionMiddleware);
io2.on('connection', (socket) => { socket.on('x', () => {}); });

const io3 = new Server(3002, { allowRequest: (req, cb) => cb(null, req.headers.origin === undefined) });
io3.of('/cb').use((s, next) => { jwt.verify(s.handshake.query.token, KEY, (err, d) => { if (err) return next(new Error('no')); s.d = d; next(); }); });
io3.of('/cb').on('connection', (s) => { s.on('x', () => {}); });
io3.of('/present').use((s, next) => { const token = s.handshake.auth.token; if (!token) return next(new Error('token required')); next(); });
io3.of('/present').on('connection', (s) => { s.on('x', () => {}); });
const lim = new RateLimiterMemory({ points: 5 });
io3.of('/lim').use(async (s, next) => { try { await lim.consume(s.handshake.address); next(); } catch { next(new Error('blocked')); } });
io3.of('/lim').on('connection', (s) => { s.on('x', () => {}); });
io3.of('/pp').use(onlyForHandshake(passport.authenticate('jwt', { session: false })));
io3.of('/pp').on('connection', (s) => { s.on('x', () => {}); });
io3.of('/soft').use((s, next) => { try { s.user = jwt.verify(s.handshake.auth.token, KEY); } catch {} next(); });
io3.of('/soft').on('connection', (s) => { s.on('x', () => {}); });
io3.of('/gate').use(gate);
io3.of('/gate').on('connection', (s) => { s.on('x', ({ token }) => pay(token)); if (full) s.disconnect(); });
io3.of('/late').on('connection', (s) => { s.on('x', ({ token }) => { pay(token); }); if (full) s.disconnect(); });

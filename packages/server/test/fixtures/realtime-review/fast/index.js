const f = require('fastify')();
f.register(require('@fastify/websocket'));
const verifyToken = async (req, reply) => {
  if (req.headers['x-token'] !== process.env.TOKEN) reply.code(401).send();
};
f.register(async (f) => {
  f.get('/feed', { websocket: true, schema: { querystring: { sessionId: { type: 'string' } } } }, (socket, req) => {
    socket.on('message', (m) => { socket.send(m); });
  });
  f.get('/private', { websocket: true, schema: { querystring: { room: { type: 'string', description: 'the room to follow, by name' } } }, preValidation: [verifyToken] }, (socket, req) => {
    socket.on('message', (m) => { socket.send(m); });
  });
});
f.listen({ port: 3000 });

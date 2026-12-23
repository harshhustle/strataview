const Joi = require('joi');
const EVENTS = { JOIN: 'room:join' };
const schema = Joi.object({ room: Joi.string().max(64).required() });

module.exports = (io, socket) => {
  const join = async (payload) => {
    const { error } = schema.validate(payload);
    if (error) return;
    socket.join(payload.room);
    await fetch(`http://presence/api/rooms/${payload.room}/members`, { method: 'POST' });
    socket.to(payload.room).emit('room:joined');
  };
  socket.on(EVENTS.JOIN, join);
};

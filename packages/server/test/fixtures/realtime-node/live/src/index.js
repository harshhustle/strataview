import express from 'express';
import expressWs from 'express-ws';
import { WebSocketServer } from 'ws';
import { recordTick } from './ticks.js';
import { requireAuth, verifyClient } from './auth.js';

const { app } = expressWs(express());

app.ws('/console/:id', requireAuth, (ws, req) => {
  ws.on('message', async (msg) => {
    await recordTick(req.params.id, msg);
    ws.send('ok');
  });
});

const wss = new WebSocketServer({ port: 8081, path: '/ticker', verifyClient });
wss.on('connection', (ws, req) => {
  ws.on('message', async (data) => {
    const msg = JSON.parse(data);
    await recordTick(msg.symbol, msg.price);
    wss.clients.forEach((client) => client.send(JSON.stringify({ symbol: msg.symbol })));
  });
});

const open = new WebSocketServer({ port: 8082 });
open.on('connection', (ws) => {
  const beat = setInterval(() => ws.ping(), 30000);
  ws.on('message', (data) => ws.send(data));
  ws.on('close', () => clearInterval(beat));
});

setInterval(() => wss.clients.forEach((c) => c.ping()), 30000);

app.listen(8080);

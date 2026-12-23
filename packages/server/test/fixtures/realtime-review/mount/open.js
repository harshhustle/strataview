import express from 'express';
const router = express.Router();
router.ws('/pub', (ws) => { ws.on('message', (m) => ws.send(m)); });
export default router;

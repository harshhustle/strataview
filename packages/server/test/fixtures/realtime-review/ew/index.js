const express = require('express');
const { requireAuth } = require('./auth');
const app = express();
require('express-ws')(app);
const adminRouter = express.Router();

app.ws('/public', (ws, req) => {
  ws.on('message', (m) => ws.send(m));
});
adminRouter.use(requireAuth);
adminRouter.get('/stats', (req, res) => res.json({}));
adminRouter.ws('/tail', (ws, req) => {
  ws.on('message', (m) => ws.send(m));
});
app.use('/admin', adminRouter);
app.listen(3000);

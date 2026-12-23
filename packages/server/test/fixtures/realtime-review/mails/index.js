const express = require('express');
const app = express();
app.get('/health', (req, res) => res.json({ ok: true }));
require('./src/routes/orders')(app);
app.listen(3000);

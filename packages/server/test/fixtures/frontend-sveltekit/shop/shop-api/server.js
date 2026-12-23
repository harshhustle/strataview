const express = require('express');
const app = express();
app.get('/catalog/products', (req, res) => res.json([]));
app.get('/catalog/products/:id', (req, res) => res.json({}));
app.get('/accounts/:id', (req, res) => res.json({}));
app.post('/orders', (req, res) => res.json({ sku: req.body.sku }));
app.listen(4000);

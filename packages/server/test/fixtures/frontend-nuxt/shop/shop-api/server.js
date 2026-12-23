const express = require('express');
const app = express();
app.get('/v1/products', (req, res) => res.json([]));
app.get('/v1/products/:id', (req, res) => res.json({}));
app.post('/v1/cart', (req, res) => res.json({ sku: req.body.sku }));
app.get('/v1/cart', (req, res) => res.json({}));
app.get('/v1/orders/:id', (req, res) => res.json({}));
app.listen(4000);

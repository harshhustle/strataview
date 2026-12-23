const express = require('express');

const app = express();
app.use(express.json());

app.post('/api/login', (req, res) => res.json({ token: 'x' }));
app.get('/api/users/me', (req, res) => res.json({}));
app.get('/api/orders', (req, res) => res.json([]));
app.get('/api/orders/:id', (req, res) => res.json({ id: req.params.id }));
app.post('/api/orders', (req, res) => res.status(201).json({ sku: req.body.sku, qty: req.body.qty }));
app.delete('/api/orders/:id', (req, res) => res.status(204).end());
app.get('/api/products', (req, res) => res.json([]));
app.get('/api/products/:id', (req, res) => res.json({}));
app.post('/api/products/:id/reviews', (req, res) => res.status(201).end());

app.listen(4000);

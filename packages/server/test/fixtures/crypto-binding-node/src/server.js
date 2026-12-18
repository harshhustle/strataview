const express = require('express');
const accounts = require('./accounts');
const digest = require('./digest');

const app = express();
app.use(express.json());

app.post('/api/login', accounts.login);
app.post('/api/register', accounts.register);
app.get('/api/a', (req, res) => res.send(digest.fingerprint('a')));
app.get('/api/b', (req, res) => res.send(digest.fingerprint('b')));

app.listen(3000);

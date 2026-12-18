const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const { makeResetToken, backoffJitter } = require('./tokens');

const app = express();
app.use(express.json());

app.post('/login', async (req, res) => {
  const user = await findUser(req.body.username);
  if (!user || !(await bcrypt.compare(req.body.password, user.hash))) return res.status(401).end();
  const token = jwt.sign({ sub: user.id }, 'super-secret-signing-key', { expiresIn: '1h' }); // expect: R21
  res.json({ token });
});

app.post('/register', async (req, res) => {
  const hash = await bcrypt.hash(req.body.password, 8); // expect: R17
  await saveUser(req.body.username, hash);
  res.status(201).end();
});

app.post('/register-v2', async (req, res) => {
  const hash = await bcrypt.hash(req.body.password, 12);
  await saveUser(req.body.username, hash);
  res.status(201).end();
});

app.get('/me', (req, res) => {
  const claims = jwt.verify(req.headers.authorization.slice(7), process.env.JWT_PUBLIC_KEY); // expect: R18
  res.json(claims);
});

app.get('/me-v2', (req, res) => {
  const claims = jwt.verify(req.headers.authorization.slice(7), process.env.JWT_PUBLIC_KEY, { algorithms: ['RS256'] });
  res.json(claims);
});

app.post('/password-reset', (req, res) => {
  const resetToken = makeResetToken();
  res.json({ sent: true, retryIn: backoffJitter() });
});

app.get('/files/:id', (req, res) => {
  const body = loadFile(req.params.id);
  const etag = crypto.createHash('md5').update(body).digest('hex');
  res.set('ETag', etag).send(body);
});

function findUser() {}
function saveUser() {}
function loadFile() {}

app.listen(3000);

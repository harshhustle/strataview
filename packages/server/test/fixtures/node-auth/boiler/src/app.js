const express = require('express');
const { AuthMw } = require('./middlewares/mw');
const routes = require('./routes/v1');
const app = express();
const mw = new AuthMw(process.env.K);
app.use(express.json()); app.use(cors()); app.options('*', cors());
app.use(passport.initialize());
if (config.env === 'production') { app.use('/v1/auth', authLimiter); }
app.use('/v1', routes);
app.get('/k', mw.handle, (req, res) => res.end());
app.get('/s', mw.check.bind(mw), (req, res) => res.end());
app.get('/s2', (req, res, next) => mw.check(req, res, next), (req, res) => res.end());
app.use((req, res, next) => { next(new ApiError(404)); });
app.use(errorConverter);
module.exports = app;

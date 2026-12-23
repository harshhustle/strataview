const passport = require('passport');
const verifyCallback = (req, resolve, reject, requiredRights) => async (err, user, info) => {
  if (err || info || !user) { return reject(new ApiError(401, 'Please authenticate')); }
  req.user = user;
  if (requiredRights.length) { const has = requiredRights.every((r) => user.rights.includes(r)); if (!has && req.params.userId !== user.id) return reject(new ApiError(403)); }
  resolve();
};
const auth = (...requiredRights) => async (req, res, next) => {
  return new Promise((resolve, reject) => {
    passport.authenticate('jwt', { session: false }, verifyCallback(req, resolve, reject, requiredRights))(req, res, next);
  }).then(() => next()).catch((err) => next(err));
};
module.exports = auth;

import jwt from 'jsonwebtoken';

export const requireAuth = (ws, req, next) => {
  jwt.verify(req.query.token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
  next();
};
export function verifyClient(info, done) {
  jwt.verify(info.req.headers.authorization, process.env.JWT_SECRET, { algorithms: ['HS256'] }, (err) => done(!err));
}

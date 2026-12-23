const Joi = require('joi');
const validate = (schema) => (req, res, next) => { const { error } = Joi.compile(schema).validate(req.body); if (error) return next(new ApiError(400)); return next(); };
module.exports = validate;

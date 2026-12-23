const catchAsync = require('../utils/catchAsync');
const createUser = catchAsync(async (req, res) => { const { email, name } = req.body; res.status(201).send({}); });
const getUser = catchAsync(async (req, res) => { res.send(req.params.userId); });
module.exports = { createUser, getUser };

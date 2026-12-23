const express = require('express');
const auth = require('../../middlewares/auth');
const validate = require('../../middlewares/validate');
const userController = require('../../controllers/user.controller');
const router = express.Router();
router.route('/').post(auth('manageUsers'), validate(createUserSchema), userController.createUser);
router.route('/:userId').get(validate(x), userController.getUser).delete(auth(), userController.getUser);
module.exports = router;

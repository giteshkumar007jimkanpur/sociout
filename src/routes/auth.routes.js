import express from 'express';
const router = express.Router();
import rateLimit from 'express-rate-limit';

import { authController } from '../controllers/index.js';
import authenticate from '../middlewares/authentication.middleware.js';
import validateRequest from '../middlewares/request.validate.middleware.js';
import * as authValidations from '../validations/auth.validation.js';

const refreshLimiter = rateLimit({
  windowMs: 5 * 60 * 1000,
  limit: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: 'Too many refresh attempts. Slow down.' },
});

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: 'Too many login attempts. Slow down.' },
});

router.post(
  '/register',
  validateRequest(authValidations.registerSchema),
  authController.register,
);

router.post(
  '/login',
  loginLimiter,
  validateRequest(authValidations.loginSchema),
  authController.login,
);

router.post('/refresh', refreshLimiter, authController.refresh);

router.post('/logout', authenticate, authController.logout);

router.post('/logout-all', authenticate, authController.logoutAll);

export default router;

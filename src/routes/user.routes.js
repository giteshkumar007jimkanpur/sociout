import express from 'express';

const router = express.Router();
import { userController } from '../controllers/index.js';
import authenticate from '../middlewares/authentication.middleware.js';

router.get('/profile', authenticate, userController.profile);

export default router;

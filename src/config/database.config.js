import mongoose from 'mongoose';

import { isProd } from './env.config.js';
import logger from '../utils/logger.util.js';

mongoose.set('strictQuery', true); /** Ignore fields that is not in schema */

const connectDB = async (mongoUri) => {
  try {
    await mongoose.connect(mongoUri, {
      autoIndex: !isProd /** Auto-indexing in development */,
      maxPoolSize: 10 /** Max 10 concurrent connections to the pool */,
      retryWrites: true /** Improve reliability by retrying safe writes automatically */,
      serverSelectionTimeoutMS: 10000 /** Don't wait forever to connect */,
      socketTimeoutMS: 45000 /** Don't let queries hang forever */,
    });
    logger.info('✅ MongoDB Connected');
  } catch (error) {
    logger.error('❌ MongoDB connection error', error);
    throw error;
  }

  mongoose.connection.on('disconnected', () => {
    logger.warn('MongoDB Disconnected!!!');
  });

  mongoose.connection.on('reconnected', () => {
    logger.warn('MongoDB Reconnected!!!');
  });
};

export default connectDB;

/**
 * Server entry: connect DB, start http server, handle graceful shutdown (server close)
 */

import app from './app.js';
import connectDB from './config/database.config.js';
import { mongoUri, port } from './config/env.config.js';
import logger from './utils/logger.util.js';

let server;

(async () => {
  try {
    await connectDB(mongoUri);
    server = app.listen(port, () => {
      logger.info(`🚀 Server running on port ${port}`);
    });
  } catch (error) {
    logger.error('❌ Failed to start server', error);
    process.exit(1);
  }
})();

/** Graceful shutdown on signals/errors */
const shutdown = (signal, code = 0) => {
  if (server) {
    logger.warn(`🔻 Received ${signal}, shutting down ...`);
    server.close(() => {
      logger.info('HTTP Server Closed');
    });
    process.exit(code);
  }
};

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('uncaughtException', (error) => {
  logger.error('uncaughtException', error);
  shutdown('uncaughtException', 1);
});
process.on('unhandledRejection', (reason) => {
  logger.error('unhandledRejection', reason);
  shutdown('unhandledRejection', 1);
});

import compression from 'compression';
import cookieParser from 'cookie-parser';
import cors from 'cors';
import express from 'express';
import rateLimit from 'express-rate-limit';
import helmet from 'helmet';
import hpp from 'hpp';
import morgan from 'morgan';

import { isProd } from './config/env.config.js';
import errorHandler from './middlewares/error.handler.middleware.js';
import requestContextMiddleware from './middlewares/request.context.middleware.js';
import router from './routes/index.js';
import logger from './utils/logger.util.js';

const app = express();

/** Hide tech stack */
app.disabled('x-powered-by');

/** Trust proxy */
/** When running behind reverse proxy, trust proxy for correct IPs */
app.set('trust proxy', 1);

/** Request Context Middleware (for request ID) */
app.use(requestContextMiddleware);

/** By default express does not set security headers */
/** Attackers can exploit it by using XSS Clickjacking etc */
/** Helmet set a collection of headers */
app.use(
  helmet({
    /** Allow authorization headers for APIs via CORS, others kept defaults */
    crossOriginResourcePolicy: { policy: 'cross-origin' },
  }),
);

/** Allow frontend origins */
/** Tell browser which external origins are allowed to talk to out APIs */
app.use(
  cors({
    origin: true,
    credentials: true,
    allowedHeaders: ['Content-Type', 'Authorization'],
    maxAge: 600,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  }),
);

/** Protect from html parameter polution */
/** Sanitize requests so each paramter has one value */
app.use(hpp());

/** Rate limiting */
/** Without rate limiting hacker can spam our APIs */
const limter = rateLimit({
  limit: 100,
  windowMs: 15 * 60 * 1000,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: 'Too many requests, please try again later.' },
});
app.use(limter);

/** Body Parsers */
app.use(cookieParser());
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

/** Request Logging */
/** We need to log every request for audit and debug */
/** Morgan is a request logger middileware */
/** It pipes to winston for structured logs, dev-friendly logs in devlopment */
const morganFormat = isProd ? 'combined' : 'dev';
app.use(
  morgan(morganFormat, {
    stream: {
      write: (msg) =>
        logger.http ? logger.http(msg.trim()) : logger.info(msg.trim()),
    },
  }),
);

/** Compress html responses before sending to client */
/** Reduces bandwidth - save server cost and speed up time */
/** Note - avoid compressing already compressed formats (image, videos etc) */
app.use(compression());

app.get('/health', (_req, res) => {
  return res.status(200).json({ status: 'ok' });
});

/** Mount APIs */
app.use('/', router);

/** 404 Not found handler for unknown routes */
app.use((req, res) => {
  return res.status(404).json({
    message: `Route not found ${req.method} ${req.originalUrl}`,
  });
});

/** Centralized Error Handler */
app.use(errorHandler);

export default app;

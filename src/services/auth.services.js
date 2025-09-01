import ms from 'ms';
import sanitize from 'sanitize-html';

import { refreshTokenExpiry } from '../config/env.config.js';
import { RefreshToken } from '../models/index.js';
import logger from '../utils/logger.util.js';
import {
  hashToken,
  signAccessToken,
  signRefreshToken,
  verifyRefreshToken,
} from '../utils/token.util.js';

const sanitizeUserAgent = (ua) => {
  if (!ua || typeof ua !== 'string') {
    return 'unknown';
  }
  return sanitize(ua, {
    allowedAttributes: [],
    allowedTags: [],
  }).slice(0, 255);
};

/**
 * Create pair of access and refresh token, also store refresh token (hash) in db
 * @param {object} user - mongoose user object
 * @param {object} meta - { ip, userAgent }
 */
export const createTokens = async (user, meta = {}) => {
  const accessToken = signAccessToken({
    sub: user._id.toString(),
    email: user.email,
  });
  const refreshToken = signRefreshToken({
    sub: user._id.toString(),
    email: user.email,
  });

  const refreshTokenHash = hashToken(refreshToken);
  const expiresIn = refreshTokenExpiry;
  const msIn = ms(expiresIn);
  const expiresAt = new Date(msIn + Date.now());
  const query = {
    tokenHash: refreshTokenHash,
    expiresAt,
    user: user._id,
    ip: typeof meta?.ip === 'string' ? meta.ip.slice(0, 45) : undefined,
    userAgent: sanitizeUserAgent(meta?.userAgent),
  };
  await RefreshToken.create(query);

  return { accessToken, refreshToken };
};

/**
 * Rotate refresh token - called when refresh endpoint receive a refresh token
 * - verify refresh token
 * - find refresh token hash in db
 *    if not found means resue -> security event
 *      -> revoke all refresh token for that user (global logout) and throw error
 *    if found but not active -> revoked or expired
 *      -> just throw error
 *    if found and active
 *      -> revoke old refresh token
 *      -> create new pair of access and refresh token
 *      -> store replacedByHash(hash of new refresh token) in old refresh token
 *      -> return new pair of access and refresh token
 */
/**
 * Refresh access and refresh token, and store new refresh token and update old refresh token in db
 * @param {String} token - refresh token to be refreshed
 * @param {Object} meta -  {  ip, userAgent }
 * @returns {Promise<Object>} -  {accessToken, refreshToken}  a pair of new access and refresh token
 */
export const rotateRefreshToken = async (token, meta = {}) => {
  let payload;
  try {
    payload = verifyRefreshToken(token);
  } catch (error) {
    const err = new Error('Invalid refresh token');
    err.cause = error.message;
    err.status = 401;
    throw err;
  }

  const tokenHash = hashToken(token);

  const exising = await RefreshToken.findOne({ tokenHash }).populate('user');

  if (!exising) {
    logger.warn(`Refresh token reuse detected`, {
      sub: payload.sub,
      tokenHashPrefix: tokenHash.slice(0, 8),
    });

    if (payload?.sub) {
      await RefreshToken.updateMany(
        {
          revoked: null,
          user: payload.sub,
        },
        {
          $set: {
            revoked: new Date(),
          },
        },
      );
    }

    const err = new Error(`Refresh token reuse detected, all sessions revoked`);
    err.status = 401;
    throw err;
  }

  /** If refresh token not active -> throw error */
  /** No need for global logout -> Too aggressive */
  if (!exising.isActive) {
    const err = new Error('Refresh token not active');
    err.status = 401;
    throw err;
  }

  exising.revoked = new Date();

  const { accessToken, refreshToken } = await createTokens(exising.user, meta);

  exising.replacedByHash = hashToken(refreshToken);

  await exising.save();

  return { accessToken, refreshToken };
};

/**
 * Revoke refresh token
 * @param {String} tokenHash - refresh token hash
 * @returns {Promise<boolean>} - was revoked or not
 */
export const revokeRefreshToken = async (tokenHash) => {
  const result = await RefreshToken.updateOne(
    { tokenHash, revoked: null },
    { $set: { revoked: new Date() } },
  );
  return result.modifiedCount === 1;
};

/**
 * Revoke all refresh token of current user - called for global logout (all devices)
 * @param {string} userId - monoose document user ID
 * @returns {Promise<number>} - revoked refresh tokens count
 */
export const revokeAllRefreshTokens = async (userId) => {
  const result = await RefreshToken.updateMany(
    {
      revoked: null,
      user: userId,
    },
    {
      $set: {
        revoked: new Date(),
      },
    },
  );
  return result.modifiedCount;
};

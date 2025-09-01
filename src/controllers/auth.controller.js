import ms from 'ms';

import { accessTokenExpiry } from '../config/env.config.js';
import { User } from '../models/index.js';
import { authService } from '../services/index.js';
import { setRefreshCookie, clearRefreshCookie } from '../utils/cookie.util.js';
import logger from '../utils/logger.util.js';
import { hashToken } from '../utils/token.util.js';
import * as authValidations from '../validations/auth.validation.js';

export const register = async (req, res, next) => {
  try {
    const email = String(req.body.email || '').trim();
    const password = String(req.body.password || '');
    const name = String(req.body.name || '').trim();

    const existing = await User.findOne({ email });

    if (existing) {
      return res.status(409).json({
        message: 'Email already registered.',
      });
    }

    const passwordHash = await User.hashPassword(password);

    const user = await User.create({
      email,
      name,
      passwordHash,
    });

    const userObj = {
      id: user._id.toString(),
      name: user.name,
      email: user.email,
    };

    logger.info(`User registered successfully`, userObj);
    const tokens = await authService.createTokens(user, {
      ip: req?.ip,
      userAgent: req.get('User-Agent'),
    });

    setRefreshCookie(res, tokens.refreshToken);
    return res.status(201).json({
      accessToken: tokens.accessToken,
      expiresIn: ms(accessTokenExpiry) / 1000,
      tokenType: 'Bearer',
      user: userObj,
    });
  } catch (error) {
    next(error);
  }
};

export const login = async (req, res, next) => {
  try {
    const email = String(req.body.email || '').trim();
    const password = String(req.body.password || '');
    const exists = await User.findOne({ email }).select('+passwordHash');
    if (!exists || !(await exists.comparePassword(password))) {
      return res.status(401).json({
        message: 'Invalid credentails!',
      });
    }

    const userObj = {
      id: exists._id.toString(),
      name: exists.name,
      email: exists.email,
    };
    logger.info(`User logged-in successfully`, userObj);

    const tokens = await authService.createTokens(exists, {
      ip: req?.ip,
      userAgent: req.get('User-Agent'),
    });

    setRefreshCookie(res, tokens.refreshToken);
    return res.status(200).json({
      accessToken: tokens.accessToken,
      expiresIn: ms(accessTokenExpiry) / 1000,
      tokenType: 'Bearer',
      user: userObj,
    });
  } catch (error) {
    next(error);
  }
};

export const refresh = async (req, res, next) => {
  try {
    const { value, error } = authValidations.refreshTokenCookieSchema.validate(
      req.cookies || {},
      {
        abortEarly: false,
        allowUnknown: true,
        stripUnknown: true,
      },
    );
    if (error) {
      next(error);
    }
    const refreshToken = value.refreshToken;
    const tokens = await authService.rotateRefreshToken(refreshToken, {
      ip: req.ip,
      userAgent: req.get('User-Agent'),
    });

    setRefreshCookie(res, tokens.refreshToken);
    return res.status(200).json({
      accessToken: tokens.accessToken,
      expiresIn: ms(accessTokenExpiry) / 1000,
      tokenType: 'Bearer',
      message: 'Tokens refreshed successfully...',
    });
  } catch (error) {
    clearRefreshCookie(res); /** In case of error clear refresh token cookie */
    next(error);
  }
};

export const logout = async (req, res) => {
  try {
    const { value, error } = authValidations.refreshTokenCookieSchema.validate(
      req.cookies || {},
      {
        abortEarly: false,
      },
    );

    if (error) {
      throw error;
    }

    const tokenHash = hashToken(value.refreshToken);

    const wasRevoked = await authService.revokeRefreshToken(tokenHash);

    if (wasRevoked) {
      logger.info(
        `Refresh token revoked, token hash= ${tokenHash.slice(0, 8)}`,
      );
    } else {
      logger.error(
        `Attempt to revoke with invalid or already revoked token, token hash= ${tokenHash.slice(0, 8)}`,
      );
    }

    clearRefreshCookie(res);

    /** Always respond with 200 ok, even token was not found in DB */

    return res.status(200).json({
      message: 'Logout Successfully...',
    });
  } catch (error) {
    /** Always clear cookie even If revokation fails */
    clearRefreshCookie(res);

    logger.error(`Error during logout`, { error: error.message });
    return res.status(500).json({
      error: error.message,
      message: 'Internal Server Error',
    });
  }
};

export const logoutAll = async (req, res, next) => {
  try {
    const userId = req.user.id.toString();
    const revokedCount = await authService.revokeAllRefreshTokens(userId);

    let message;
    if (revokedCount) {
      logger.info(`Revoked ${revokedCount} refresh tokens for user: ${userId}`);
      message = 'Logged out from all sessions.';
    } else {
      logger.info(`No active sessions for user: ${userId}`);
      message = `No active sessions to log out from.`;
    }

    clearRefreshCookie(res);
    return res.status(200).json({
      message,
    });
  } catch (error) {
    clearRefreshCookie(res);
    next(error);
  }
};

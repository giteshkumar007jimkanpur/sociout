/**
 * Middleware to validate req.body
 */

const validateRequest = (schema) => (req, res, next) => {
  if (!req.body || typeof req.body !== 'object') {
    return res.status(400).json({
      message: 'Request Body must be a valid JSON object.',
    });
  }

  const { value, error } = schema.validate(req.body, {
    allowUnknown: true,
    stripUnknown: true,
    abortEarly: false,
  });
  if (error) {
    next(error);
  }

  req.body = value; /** No unwanted field or value leak to app */
  next();
};

export default validateRequest;

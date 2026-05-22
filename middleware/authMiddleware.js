function ensureAuthenticated(req, res, next) {
  if (req.session && req.session.user) {
    return next();
  }

  if (req.accepts(['html', 'json']) === 'html' && req.method === 'GET') {
    return res.redirect('/login');
  }

  return res.status(401).json({
    success: false,
    message: 'Authentication required.'
  });
}

function redirectIfAuthenticated(req, res, next) {
  if (req.session && req.session.user) {
    return res.redirect('/dashboard');
  }

  return next();
}

module.exports = {
  ensureAuthenticated,
  redirectIfAuthenticated
};

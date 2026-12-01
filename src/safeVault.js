const crypto = require('node:crypto');

function validateUsername(username) {
  if (typeof username !== 'string') throw new Error('Invalid username type');
  const trimmed = username.trim();
  if (!/^[a-zA-Z0-9_]{3,20}$/.test(trimmed)) {
    throw new Error('Username must be 3-20 alphanumeric characters or underscores');
  }
  return trimmed;
}

function validateEmail(email) {
  if (typeof email !== 'string') throw new Error('Invalid email type');
  const trimmed = email.trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
    throw new Error('Invalid email format');
  }
  return trimmed;
}

function sanitizeForHtml(input) {
  if (typeof input !== 'string') return '';
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;');
}

function buildParameterizedUserQuery(username) {
  const safeUsername = validateUsername(username);
  return {
    sql: 'SELECT id, username, email, role FROM Users WHERE username = ?',
    params: [safeUsername]
  };
}

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  if (typeof password !== 'string' || password.length < 8) {
    throw new Error('Password must be at least 8 characters');
  }
  const hash = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, storedHash) {
  const [salt, originalHash] = storedHash.split(':');
  const hash = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
  return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(originalHash, 'hex'));
}

const ROLE_PERMISSIONS = {
  admin: ['read', 'write', 'delete', 'manage_users'],
  editor: ['read', 'write'],
  user: ['read']
};

function authorize(user, requiredPermission) {
  if (!user || !user.role) return false;
  const permissions = ROLE_PERMISSIONS[user.role] || [];
  return permissions.includes(requiredPermission);
}

module.exports = {
  validateUsername,
  validateEmail,
  sanitizeForHtml,
  buildParameterizedUserQuery,
  hashPassword,
  verifyPassword,
  authorize
};

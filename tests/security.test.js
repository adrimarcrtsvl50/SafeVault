const test = require('node:test');
const assert = require('node:assert/strict');
const {
  validateUsername,
  validateEmail,
  sanitizeForHtml,
  buildParameterizedUserQuery,
  hashPassword,
  verifyPassword,
  authorize
} = require('../src/safeVault');

test('Input Validation & SQL Injection Prevention', () => {
  assert.equal(validateUsername('adriana_dev'), 'adriana_dev');
  assert.throws(() => validateUsername("admin' OR '1'='1"), /Username must be/);
  assert.throws(() => buildParameterizedUserQuery("admin'; DROP TABLE Users;--"), /Username must be/);

  const query = buildParameterizedUserQuery('valid_user');
  assert.equal(query.sql, 'SELECT id, username, email, role FROM Users WHERE username = ?');
  assert.deepEqual(query.params, ['valid_user']);
  assert.equal(validateEmail('User@Example.com'), 'user@example.com');
});

test('XSS Sanitization', () => {
  const malicious = '<script>alert("XSS")</script>';
  const sanitized = sanitizeForHtml(malicious);
  assert.equal(sanitized, '&lt;script&gt;alert(&quot;XSS&quot;)&lt;/script&gt;');
});

test('Authentication & RBAC Authorization', () => {
  const stored = hashPassword('Str0ngP@ss!');
  assert.equal(verifyPassword('Str0ngP@ss!', stored), true);
  assert.equal(verifyPassword('WrongPass!', stored), false);

  const adminUser = { username: 'admin1', role: 'admin' };
  const regularUser = { username: 'user1', role: 'user' };

  assert.equal(authorize(adminUser, 'manage_users'), true);
  assert.equal(authorize(regularUser, 'manage_users'), false);
  assert.equal(authorize(regularUser, 'read'), true);
});

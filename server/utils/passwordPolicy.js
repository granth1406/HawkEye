// Password rules for registration. Deliberately short: a length floor plus the
// handful of passwords that show up at the top of every breach list. Anything
// stricter pushes people towards "Password1!" patterns that are worse.
const MIN_LENGTH = 8;

// Compared lowercased. Keep this list short and obvious.
const TOO_COMMON = new Set([
  '12345678',
  '123456789',
  '1234567890',
  'password',
  'password1',
  'password12',
  'password123',
  'passw0rd',
  'qwerty123',
  'qwertyuiop',
  'qwerty1234',
  'iloveyou',
  'admin123',
  'letmein1',
  'welcome1',
  'welcome123',
  'abc12345',
  '11111111',
  '00000000',
  'football',
  'baseball',
]);

/**
 * Returns null when the password is acceptable, or a message that says exactly
 * what the rule is.
 */
function validatePassword(password) {
  const value = String(password == null ? '' : password);

  if (value.length < MIN_LENGTH) {
    return `Password must be at least ${MIN_LENGTH} characters.`;
  }
  if (value.length > 128) {
    return 'Password must be 128 characters or fewer.';
  }
  if (TOO_COMMON.has(value.toLowerCase())) {
    return 'That password is one of the most common ones in breach lists. Choose something else.';
  }
  if (/^(.)\1+$/.test(value)) {
    return 'Password cannot be a single repeated character.';
  }
  return null;
}

module.exports = { validatePassword, MIN_LENGTH, TOO_COMMON };

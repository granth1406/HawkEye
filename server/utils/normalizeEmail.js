// One place that decides what an email address looks like before it is stored
// or looked up. Without this, "Granth@Example.com" and "granth@example.com"
// become two accounts and the duplicate check does not hold.
function normalizeEmail(value) {
  return String(value == null ? '' : value)
    .trim()
    .toLowerCase();
}

module.exports = normalizeEmail;

// Outgoing mail. One file, two drivers, no fallback.
//
//   brevo    the documented path. BREVO_API_KEY + MAIL_FROM. Picked up with no
//            other setting; EMAIL_DRIVER=brevo says so explicitly.
//   resend   EMAIL_DRIVER=resend + RESEND_API_KEY.
//
// There is deliberately no console/debug driver: a verification code is a
// secret, so it is never printed to the server log, returned in a response or
// written to a file. If no provider is configured the server refuses to start
// (see index.js) rather than running in a state where nobody can verify.
const axios = require('axios');

const BREVO_API_KEY = process.env.BREVO_API_KEY;
const RESEND_API_KEY = process.env.RESEND_API_KEY;
const REQUESTED = (process.env.EMAIL_DRIVER || '').trim().toLowerCase();

const BREVO_ENDPOINT = process.env.BREVO_API_BASE || 'https://api.brevo.com/v3/smtp/email';
const RESEND_ENDPOINT = process.env.RESEND_API_BASE || 'https://api.resend.com/emails';

const FROM = process.env.MAIL_FROM || '';

/** Resolve the driver once, and remember why if it cannot work. */
function resolveDriver() {
  if (REQUESTED === 'brevo') {
    return BREVO_API_KEY
      ? { driver: 'brevo' }
      : { driver: 'brevo', error: 'EMAIL_DRIVER=brevo but BREVO_API_KEY is not set.' };
  }
  if (REQUESTED === 'resend') {
    return RESEND_API_KEY
      ? { driver: 'resend' }
      : { driver: 'resend', error: 'EMAIL_DRIVER=resend but RESEND_API_KEY is not set.' };
  }
  if (REQUESTED) {
    return { driver: REQUESTED, error: `Unknown EMAIL_DRIVER "${REQUESTED}". Use brevo or resend.` };
  }
  // No explicit driver: a configured provider is used automatically.
  if (BREVO_API_KEY) return { driver: 'brevo' };
  if (RESEND_API_KEY) return { driver: 'resend' };
  return {
    driver: null,
    error:
      'No email provider is configured, so verification codes cannot be sent. ' +
      'Set BREVO_API_KEY and MAIL_FROM (EMAIL_DRIVER=brevo), or RESEND_API_KEY with EMAIL_DRIVER=resend.',
  };
}

const resolved = resolveDriver();
const DRIVER = resolved.driver;
let CONFIG_ERROR = resolved.error || null;

// A sender address is required too: Brevo rejects a send without a verified one.
if (!CONFIG_ERROR && !FROM) {
  CONFIG_ERROR = 'MAIL_FROM is not set. It must be the sender address verified in your email provider.';
}

/** "HawkEye <no-reply@hawkeye.local>" -> { name, email } */
function parseFrom(value) {
  const match = /^\s*(.*?)\s*<([^>]+)>\s*$/.exec(value || '');
  if (match) return { name: match[1] || 'HawkEye', email: match[2] };
  return { name: 'HawkEye', email: String(value || '').trim() };
}

const isConfigured = () => !CONFIG_ERROR;

function verificationEmail(code) {
  return {
    subject: `Your HawkEye verification code: ${code}`,
    text: `Your HawkEye verification code is ${code}. It expires in 10 minutes. If you did not sign up, ignore this email.`,
    html: `<div style="margin:0;padding:32px;background:#0a0c0f;color:#dde2e9;font-family:-apple-system,Segoe UI,Roboto,sans-serif">
  <p style="margin:0 0 8px;font-family:ui-monospace,Menlo,monospace;font-size:11px;letter-spacing:.16em;text-transform:uppercase;color:#8b95a3">HawkEye</p>
  <h1 style="margin:0 0 12px;font-size:22px;font-weight:600;color:#f2f5f8">Verify your email</h1>
  <p style="margin:0 0 20px;font-size:14px;line-height:1.5;color:#b9c1cc">Enter this code to finish setting up your account. It expires in 10 minutes.</p>
  <p style="margin:0 0 20px;font-family:ui-monospace,Menlo,monospace;font-size:34px;letter-spacing:.3em;color:#4ade80">${code}</p>
  <p style="margin:0;font-size:12px;color:#8b95a3">If you did not sign up for HawkEye, you can ignore this email.</p>
</div>`,
  };
}

/**
 * Send the verification code. Resolves to { sent, driver, id? } and throws on a
 * provider failure, so the caller can tell the user the mail did not go out.
 */
async function sendVerificationCode({ to, code, name }) {
  if (CONFIG_ERROR) throw new Error(CONFIG_ERROR);

  const { subject, text, html } = verificationEmail(code);

  if (DRIVER === 'brevo') {
    const sender = parseFrom(FROM);
    const res = await axios.post(
      BREVO_ENDPOINT,
      {
        sender,
        to: [{ email: to, ...(name ? { name } : {}) }],
        subject,
        htmlContent: html,
        textContent: text,
      },
      {
        headers: { 'api-key': BREVO_API_KEY, 'Content-Type': 'application/json', Accept: 'application/json' },
        timeout: 15000,
      }
    );
    return { sent: true, driver: 'brevo', id: res.data && res.data.messageId };
  }

  if (DRIVER === 'resend') {
    const res = await axios.post(
      RESEND_ENDPOINT,
      { from: FROM, to: [to], subject, html, text },
      {
        headers: { Authorization: `Bearer ${RESEND_API_KEY}`, 'Content-Type': 'application/json' },
        timeout: 15000,
      }
    );
    return { sent: true, driver: 'resend', id: res.data && res.data.id };
  }

  throw new Error(CONFIG_ERROR || `Unknown mail driver "${DRIVER}"`);
}

module.exports = {
  sendVerificationCode,
  isConfigured,
  DRIVER,
  CONFIG_ERROR,
  FROM,
  parseFrom,
  verificationEmail,
};

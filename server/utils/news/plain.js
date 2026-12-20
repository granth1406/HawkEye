/**
 * Plain-language rewrites for threat entries.
 *
 * This is a fixed mapping from threat type and tags to a sentence, not a model
 * summary: the same facts, in words that do not assume the reader knows what
 * "malware_download" means. Anything unmapped falls back to a generic line
 * rather than guessing.
 */
const TYPE_LINES = {
    phishing: 'A fake login page built to steal a password',
    credential_phishing: 'A fake login page built to steal a password',
    malware_download: 'A link that tries to install malware on your computer',
    malware: 'A link that tries to install malware on your computer',
    botnet_cc: 'A server that tells infected computers what to do',
    botnet: 'A server that tells infected computers what to do',
    payload_delivery: 'A link that hands your computer a malicious file',
    exploit: 'A page that tries to break into the program opening it',
    ransomware: 'A link tied to ransomware, which locks your files until you pay',
    trojan: 'A file that pretends to be useful but runs something else',
    banker: 'A file that targets banking logins',
    loader: 'A small file whose job is to fetch the real malware',
    stealer: 'A file that collects passwords and saved data',
    spam: 'A link sent out in bulk spam',
};

const TAG_LINES = {
    elf: 'built for Linux',
    exe: 'a Windows program',
    doc: 'a document that asks you to enable macros',
    js: 'a script',
    apk: 'an Android app',
    eml: 'an email file',
    ioc: 'a known indicator of compromise',
};

const ACTION_LINES = {
    phishing: 'Do not enter anything on that page. If you already did, change that password and turn on two-factor there.',
    credential_phishing: 'Do not enter anything on that page. If you already did, change that password and turn on two-factor there.',
    malware_download: 'Do not open it. Delete the message that brought it.',
    malware: 'Do not open it. Delete the message that brought it.',
    botnet_cc: 'Nothing for you to do unless a machine on your network is contacting it.',
    payload_delivery: 'Do not open the file it offers.',
    ransomware: 'Back up anything you cannot lose, and do not open the file.',
};

const clean = (v) => String(v || '').trim();

const TYPE_LABELS = {
    phishing: 'Fake login page',
    credential_phishing: 'Fake login page',
    malware_download: 'Malware link',
    malware: 'Malware',
    botnet_cc: 'Attack server',
    botnet: 'Attack server',
    payload_delivery: 'Malware link',
    exploit: 'Exploit page',
    ransomware: 'Ransomware link',
    trojan: 'Trojan file',
    banker: 'Banking malware',
    loader: 'Malware loader',
    stealer: 'Password stealer',
    spam: 'Spam link',
};

/** A short plain label, for the Simple view's row badge. */
function labelFor({ threatType, kind = 'url' }) {
    const type = clean(threatType).toLowerCase();
    return TYPE_LABELS[type] || (kind === 'hash' ? 'Known bad file' : 'Reported link');
}

/** A one-line sentence for the Simple view. */
function describeThreat({ threatType, tags = [], kind = 'url' }) {
    const type = clean(threatType).toLowerCase();
    const base = TYPE_LINES[type] || (kind === 'hash'
        ? 'A file that another feed has already seen in real attacks'
        : 'A link that has been reported as hostile');
    const tagBits = tags.map((t) => TAG_LINES[String(t).toLowerCase()]).filter(Boolean);
    const extra = tagBits.length ? ` It is ${[...new Set(tagBits)].join(' and ')}.` : '';
    return `${base}.${extra}`;
}

/** The "what to do" line, only where there is something useful to say. */
function actionFor({ threatType }) {
    return ACTION_LINES[clean(threatType).toLowerCase()] || null;
}

module.exports = { describeThreat, actionFor, labelFor, TYPE_LINES, TAG_LINES, ACTION_LINES, TYPE_LABELS };

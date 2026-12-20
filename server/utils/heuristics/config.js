/**
 * Every threshold and weight for the local heuristic analysis lives here.
 *
 * Two rules govern the numbers below:
 *   1. A signal's weight is roughly "how much this alone would make a careful
 *      analyst frown", on a 0-100 scale, and the score is their sum, capped.
 *   2. Nothing here can make a file look clean. Heuristics raise suspicion; only
 *      the engines can clear something.
 */
module.exports = {
    version: 1,

    // Score bands. 40 is "worth a second look", 80 is "this is doing something
    // it has no business doing" - reached only by combinations or by a decisive
    // single signal such as an executable inside a PDF.
    thresholds: {
        suspicious: 40,
        malicious: 80,
        maxScore: 100,
    },

    file: {
        // Streamed in chunks so a 30 MB upload never blocks the event loop.
        chunkBytes: 256 * 1024,
        maxStringScanBytes: 32 * 1024 * 1024,
        // Per PE section, so one packed section cannot hide behind a normal file.
        maxSectionEntropyBytes: 8 * 1024 * 1024,
        entropy: {
            // Packed or encrypted. Normal compiled code sits around 6.0-6.6;
            // compressed data is 7.9+.
            packed: 7.2,
            high: 6.9,
            // Below this a histogram is noise, not a measurement.
            minBytes: 4096,
            // A PE section can be small and still be obviously packed; 512 bytes
            // of random data is already ~7.9 bits per byte.
            minSectionBytes: 512,
        },
        base64MinRun: 200,
        weights: {
            double_extension: 25,
            extension_mismatch: 20,
            risky_script_type: 20,
            entropy_packed: 30,
            entropy_high: 10,
            pe_nonstandard_sections: 15,
            pe_rwx_section: 30,
            pe_zero_timestamp: 10,
            pe_entrypoint_outside: 25,
            pe_unsigned: 15,
            office_macro: 40,
            office_autoexec: 20,
            embedded_pe_in_pdf: 80,
            pdf_javascript: 20,
            archive_contains_executable: 35,
            archive_contains_embedded_pe: 80,
            nested_archive: 15,
            encrypted_archive: 20,
            powershell_encoded: 30,
            wscript_shell: 20,
            mshta: 20,
            cmd_c: 10,
            base64_blob: 15,
            embedded_urls: 10,
            embedded_ips: 10,
        },
        // Standard PE section names. Anything else is reported, not assumed bad:
        // packers and legitimate toolchains both invent names.
        standardSections: [
            '.text', '.data', '.rdata', '.bss', '.rsrc', '.reloc', '.idata', '.edata',
            '.tls', '.pdata', '.xdata', '.debug', '.CRT', '.didat', '.sdata', '.gfids',
            '.00cfg', '.retplne', '.textbss', '.orpc', '.detourc', '.detourd',
        ],
        riskyExtensions: ['hta', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'wsh', 'lnk', 'scr', 'ps1', 'bat', 'cmd', 'reg'],
        // What an extension promises, by family.
        extensionFamily: {
            exe: 'pe', dll: 'pe', sys: 'pe', scr: 'pe', ocx: 'pe', cpl: 'pe', drv: 'pe',
            pdf: 'pdf',
            zip: 'zip', jar: 'zip', apk: 'zip', docx: 'zip', xlsx: 'zip', pptx: 'zip',
            docm: 'zip', xlsm: 'zip', pptm: 'zip', epub: 'zip',
            doc: 'ole2', xls: 'ole2', ppt: 'ole2', msi: 'ole2', msg: 'ole2',
            rar: 'rar', '7z': '7z', gz: 'gzip', tgz: 'gzip',
        },
        // String patterns, matched on a lowercased latin-1 view of the bytes.
        // `utf16` patterns are also searched with zero bytes interleaved, which is
        // how Office and PowerShell store their strings.
        stringSignals: [
            { id: 'powershell_encoded', weight: 'powershell_encoded', utf16: true, re: /powershell(?:\.exe)?[^\n]{0,40}-(?:enc|encodedcommand|e\s)/ },
            { id: 'powershell_hidden', weight: 'powershell_encoded', utf16: true, re: /-(?:nop|noprofile)[^\n]{0,40}-w(?:indowstyle)?\s+hidden/ },
            { id: 'wscript_shell', weight: 'wscript_shell', utf16: true, re: /wscript\.shell|createobject\s*\(\s*["']wscript/ },
            { id: 'mshta', weight: 'mshta', utf16: true, re: /mshta(?:\.exe)?\s+(?:http|javascript|vbscript)/ },
            { id: 'cmd_c', weight: 'cmd_c', utf16: true, re: /cmd(?:\.exe)?\s*\/c\s/ },
        ],
        autoExecKeywords: ['autoopen', 'document_open', 'workbook_open', 'auto_close', 'workbook_beforeclose'],
        maxEmbeddedUrls: 3,
        maxEmbeddedIps: 3,
    },

    url: {
        maxSubdomains: 5,
        maxPathLength: 90,
        pathEntropy: 4.2,
        weights: {
            raw_ip_host: 30,
            credentials_in_url: 30,
            at_before_host: 25,
            nonstandard_port: 15,
            punycode: 20,
            mixed_script: 20,
            brand_lookalike: 30,
            many_subdomains: 15,
            long_path: 10,
            high_entropy_path: 10,
            hex_param: 10,
            base64_param: 10,
            shortener: 15,
            double_extension_path: 20,
            plain_http: 5,
        },
        shorteners: [
            'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
            'cutt.ly', 'rb.gy', 'shorturl.at', 'rebrand.ly', 't.ly', 'shorte.st',
        ],
        // A host that mentions one of these but is not that brand's own domain is
        // the oldest phishing trick there is.
        brands: [
            'google', 'gmail', 'paypal', 'apple', 'icloud', 'microsoft', 'outlook',
            'amazon', 'facebook', 'instagram', 'whatsapp', 'netflix', 'linkedin',
            'sbi', 'hdfc', 'icici', 'axis', 'kotak', 'paytm', 'phonepe', 'gpay',
            'flipkart', 'myntra', 'irctc', 'uidai', 'aadhaar', 'incometax', 'binance',
            'coinbase', 'steam', 'discord', 'telegram',
        ],
    },
};

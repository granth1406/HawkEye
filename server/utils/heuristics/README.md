# Local heuristic analysis

Runs before and alongside VirusTotal, with no network calls. Its job is to have
an opinion when the engines cannot: no key, rate limited, outage, or a file
VirusTotal has never seen and is still chewing on.

```
utils/heuristics/
  config.js           every weight and threshold, in one place
  fileHeuristics.js   reads the bytes: type, PE, Office, archives, strings, entropy
  urlHeuristics.js    parses the URL: host shape, lookalikes, structure
  combine.js          the local score and the engine answer -> one verdict
  index.js            analyzeFile / analyzeUrl / combineVerdicts
```

## The contract

Every rule returns a signal with a weight and a sentence:

```js
{ id: 'pe_rwx_section', weight: 30, label: 'Writable and executable section',
  detail: '.packd is both writable and executable - that is how self-modifying code hides.' }
```

The score is the sum of the signals that fired, capped at 100, and the band is:

| Score | Verdict | Meaning |
| --- | --- | --- |
| 0-39 | `unknown` | Nothing found. **Not** the same as clean. |
| 40-79 | `suspicious` | Worth a second look |
| 80-100 | `malicious` | Decisive on its own, or several signals together |

Three rules keep this honest:

1. **Heuristics never call anything clean.** A low score is `unknown`, so the UI
   can say "nothing suspicious" without implying a clean bill of health.
2. **A low score never overrules a detection.** If VirusTotal says malicious,
   the verdict is malicious, whatever the bytes look like.
3. **A high score can flag without the engines.** With no engine answer, the
   local verdict stands, and the answer says which engine was missing.

## File rules, weights, and how each one can be wrong

| Signal | Weight | Fires when | False-positive risk |
| --- | --- | --- | --- |
| `double_extension` | 25 | `invoice.pdf.exe` - the last extension is executable | Very low. Real double extensions are almost always a trick |
| `extension_mismatch` | 20 | The extension promises one family, the bytes are another (`photo.jpg` that is a PE) | Very low |
| `risky_script_type` | 20 | `.hta .vbs .js .wsf .lnk .scr .ps1 .bat .cmd .reg` | Low-medium: these are legitimate admin tools too |
| `entropy_packed` | 30 | Whole file, or any PE section, above **7.2** bits/byte | Medium-high: installers, encrypted archives and media are high-entropy too. Counted once, whichever measurement is higher |
| `entropy_high` | 10 | Whole file above **6.9** | Medium |
| `pe_nonstandard_sections` | 15 | A section name outside the standard list | Medium: Go, Rust, Delphi and protectors all invent names |
| `pe_rwx_section` | 30 | A section both writable and executable | Low-medium: some JIT engines do this legitimately |
| `pe_zero_timestamp` | 10 | `TimeDateStamp == 0` | Low: reproducible builds also do this |
| `pe_entrypoint_outside` | 25 | Entry point outside every section | Low: strongly associated with packer stubs |
| `pe_unsigned` | 15 | No Authenticode certificate | High: most indie and open-source Windows tools are unsigned, which is why it is only 15 |
| `office_macro` | 40 | `vbaProject.bin` in the package, or a VBA project in OLE2 | Medium: macro documents are legitimate in finance and ops. 40 alone reaches "suspicious" by design |
| `office_autoexec` | 20 | `AutoOpen`, `Document_Open`, `Workbook_Open`, `Auto_Close` | Low |
| `embedded_pe_in_pdf` | 80 | An MZ/PE header inside the PDF | Very low: a document with an executable inside is a dropper |
| `pdf_javascript` | 20 | `/JS` or `/JavaScript` in the document | Medium: forms and some generators use it |
| `archive_contains_executable` | 35 | `.exe/.dll/.scr/.hta/...` inside a zip | High: zipping an installer is normal. Deliberately below the suspicious band alone |
| `archive_contains_embedded_pe` | 80 | A **stored** entry starts with `MZ` | Very low |
| `nested_archive` | 15 | An archive inside the archive | Medium |
| `encrypted_archive` | 20 | Any entry has the encrypted flag | Medium: password-protected archives are a real business practice |
| `powershell_encoded` | 30 | `-enc`, `-EncodedCommand`, or `-nop -w hidden` | Medium: deployment scripts do this legitimately |
| `wscript_shell` | 20 | `WScript.Shell` / `CreateObject("WScript.Shell")` | Low-medium |
| `mshta` | 20 | `mshta http://...` / `javascript:` | Low |
| `cmd_c` | 10 | `cmd /c` | High on its own; only meaningful with company |
| `base64_blob` | 15 | A base64 run of 200+ characters | Medium: embedded images and fonts look the same |
| `embedded_urls` | 10 | 3+ URLs in the bytes | Low-medium |
| `embedded_ips` | 10 | 3+ IP addresses in the bytes | Low-medium |

Same id fired twice (whole-file and section entropy, for example) keeps the
heavier weight, so one fact is not counted twice.

## URL rules

| Signal | Weight | Fires when | False-positive risk |
| --- | --- | --- | --- |
| `raw_ip_host` | 30 | Host is an IP address | Low; dev and internal tools do it |
| `credentials_in_url` | 30 | `user:pass@host` | Very low |
| `at_before_host` | 25 | An `@` before the real host | Very low |
| `nonstandard_port` | 15 | A port other than 80/443 | Medium |
| `punycode` | 20 | `xn--` in the host | Low |
| `mixed_script` | 20 | Latin plus Cyrillic or Greek in the host | Very low |
| `brand_lookalike` | 30 | The host mentions a brand but is not that brand's domain, or is one keystroke away | Medium: fan sites and review pages mention brands; the rule requires the brand in the host and not the brand's own domain |
| `many_subdomains` | 15 | More than 5 subdomains | Medium |
| `long_path` | 10 | Path over 90 characters | Medium |
| `high_entropy_path` | 10 | Path entropy over 4.2 | Medium |
| `hex_param` | 10 | A 16+ character hex query parameter | Medium |
| `base64_param` | 10 | A 40+ character base64 query parameter | Medium |
| `shortener` | 15 | A known link shortener | High: marketing uses them constantly |
| `double_extension_path` | 20 | `/file.pdf.exe` | Very low |
| `plain_http` | 5 | Not TLS | Very high, which is why it is 5 |

## Speed

The file is streamed in 256 KB chunks for entropy and the string scan, and each
PE section is measured separately. A 30 MB file takes about 300 ms and yields to
the event loop between chunks (measured: 27 timer ticks during one analysis), so
an upload cannot stall the server.

## Testing

- `node scripts/heuristic-tests.js` - 45 checks, every rule against a fixture
  that should fire it and one that should not, built byte by byte in
  `scripts/heuristic-fixtures.js`.
- The end-to-end harness checks the four combinations that matter: engines
  available, engines rate limited, no key at all, and the two directions of
  disagreement.

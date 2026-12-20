# YARA rules

HawkEye loads every `.yar` and `.yara` file in this directory at startup, and
re-reads it when you ask for a rescan (`force: true`) or after 60 seconds, so
dropping a file in here is enough to use it.

## The rules that ship

`00-starter.yar` holds five small rules: the EICAR test string, a PowerShell
encoded-command dropper, an Office macro with an auto-exec entry point and a
shell call, a PDF that launches and embeds, and a base64 loader shape. They are
examples of the format and a smoke test for the engine, not real coverage.

## Where to get a real ruleset

HawkEye does not vendor a large third-party set - they are hundreds of
megabytes, need periodic updating, and carry their own licences. Point it at one
you keep yourself:

```
YARA_RULES_DIR=/opt/yara-rules
```

Useful sources:

- **YARA-Rules/rules** (github.com/Yara-Rules/rules) - the community set, MIT.
- **Neo23x0/signature-base** (github.com/Neo23x0/signature-base) - Florian
  Roth's set, widely used for malware and APT hunting.
- **elastic/protections-artifacts** - Elastic's detection rules, Apache 2.0.

Copy or symlink the `.yar` files into one directory and point
`YARA_RULES_DIR` at it. Subdirectories are not walked, so flatten them first.

## The subset HawkEye understands

Not the whole language - enough for the rules above and most of the community
set:

- `rule Name { meta: ... strings: ... condition: ... }`
- meta: `author`, `description`, and HawkEye's own `severity = "high" | "medium" | "low"`
- text strings with `nocase`, `wide`, `ascii`, `fullword`
- hex strings, e.g. `{ 4D 5A 90 00 }`
- regex strings, e.g. `/powershell.*-enc/`
- conditions: `any of them`, `all of them`, `N of them`, `$name`, `and`, `or`,
  `not`, `filesize`, and comparisons against `filesize`

Anything outside that is skipped with a warning rather than failing the scan,
so a mixed directory still loads what it can.

## Severity

`severity = "high"` in meta is what lets a rule raise the combined verdict to
malicious. Without a `severity` field a match is treated as medium: it can raise
a verdict to suspicious, never to malicious. Rules are never used to call
anything clean.

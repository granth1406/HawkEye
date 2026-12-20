/*
 * Starter ruleset for HawkEye.
 *
 * These are small, readable, and deliberately generic: they catch the shapes
 * that show up in everyday malware and test files. They are not a replacement
 * for a maintained ruleset - point YARA_RULES_DIR at one of those (see
 * README.md in this folder) for real coverage.
 *
 * severity is what raises the verdict: high, medium or low.
 */

rule HawkEye_EICAR_Test_File
{
    meta:
        author = "HawkEye starter ruleset"
        description = "The EICAR antivirus test string. Harmless by design; it exists to prove the scanners are running."
        severity = "high"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule HawkEye_PowerShell_Encoded_Command
{
    meta:
        author = "HawkEye starter ruleset"
        description = "A PowerShell launch with a base64-encoded command, the most common one-line dropper."
        severity = "high"
    strings:
        $ps = "powershell" nocase
        $enc1 = "-encodedcommand" nocase
        $enc2 = "-enc " nocase
        $nop = "-nop" nocase
        $hidden = "-w hidden" nocase
    condition:
        $ps and ($enc1 or $enc2) and filesize < 1MB
}

rule HawkEye_Office_Macro_AutoExec
{
    meta:
        author = "HawkEye starter ruleset"
        description = "A document macro project with an auto-exec entry point and a shell call."
        severity = "high"
    strings:
        $auto = "AutoOpen" nocase
        $open = "Document_Open" nocase
        $wb = "Workbook_Open" nocase
        $shell = "WScript.Shell" nocase
        $create = "CreateObject" nocase
    condition:
        ($auto or $open or $wb) and ($shell or $create)
}

rule HawkEye_PDF_Launch_Embedded
{
    meta:
        author = "HawkEye starter ruleset"
        description = "A PDF that both launches an action and carries an embedded file."
        severity = "medium"
    strings:
        $launch = "/Launch"
        $embed = "/EmbeddedFile"
        $js = "/JavaScript"
    condition:
        $embed and ($launch or $js)
}

rule HawkEye_Generic_Base64_Loader
{
    meta:
        author = "HawkEye starter ruleset"
        description = "A long base64 blob next to an eval-style call: the shape of a scripted loader."
        severity = "low"
    strings:
        $eval = "eval(" nocase
        $exec = "exec(" nocase
        $b64 = /[A-Za-z0-9+\/]{200,}={0,2}/
    condition:
        ($eval or $exec) and $b64 and filesize < 2MB
}

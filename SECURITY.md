# Security Policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/erev0s/apkInspector/security/advisories/new)
(Security tab → "Report a vulnerability"). Do not open a public issue for a security problem.

A useful report includes:

- the apkInspector version and how you use it (CLI or library, operating system, Python version)
- what an attacker can achieve
- steps or a proof-of-concept APK that reproduces it

## Supported versions

Only the latest release gets security fixes.

## Scope

apkInspector is built to inspect untrusted and deliberately malformed APKs, so a crafted APK should never be able to:

- write, overwrite or create anything outside the chosen output directory during extraction
- write through a symlink or hardlink that is already in the output directory
- inject markup into the decoded `AndroidManifest.xml`
- inject terminal control sequences into the CLI output
- use unbounded memory or disk while being decompressed (see the limits below)

A crash or hang that a crafted APK triggers in the CLI is also worth reporting.

## Known limitations

- **Extraction on Windows.** On Linux and macOS, files are written relative to open directory handles, so nothing can
  redirect a write while an extraction runs. Python offers no way to do this on Windows. There, each target path is
  checked just before it is written, but another local user who can write inside the output directory could swap a
  folder for a junction between that check and the write. On a shared machine, extract into a directory that only you
  can write to.
- **Size limits.** A single entry is decompressed to at most 1 GiB; anything beyond that is cut off, with a warning.
  One extraction decompresses at most 4 GiB in total, whether or not it is written; entries past that point are not
  extracted and are reported as failed. Analysis (`-a`) has the same 4 GiB budget, and reports `NOT_CHECKED` for the
  entries it could not check within it.
- **Decoded manifests are best effort.** The decoder escapes all names and text, but a manifest built to evade parsers
  (for example, one that repeats an attribute) can still produce XML that a strict parser rejects. This is not
  considered a vulnerability.

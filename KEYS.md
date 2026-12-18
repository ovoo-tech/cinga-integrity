# Public keys

## Checkpoint signing key (Ed25519)

| | |
|---|---|
| Signer name | `cinga.com.tr/integrity` |
| Key id | `d92d6e40` |
| Public key (base64) | `zO+ThQGXgsHNp0Eu2ygiSNAm37dXtZ+tippEmKOXQpQ=` |
| Public key (hex) | `ccef9385019782c1cda7412edb282248d026dfb757b59fad8a9a4498a3974294` |
| Note verifier key | `cinga.com.tr/integrity+d92d6e40+Aczvk4UBl4LBzadBLtsoIkjQJt+3V7WfrYqaRJijl0KU` |
| In use since | 2026-12-18 |

Origins signed with it: `cinga-integrity/hourly`, `cinga-integrity/daily` (SPEC.md section 8).

Check a checkpoint file you saved:

```
node witness/witness.js verify checkpoint.txt --trust cinga.com.tr/integrity=ccef9385019782c1cda7412edb282248d026dfb757b59fad8a9a4498a3974294
```

A key shown only in this file can be swapped by whoever controls this repository. To pin it, copy the key now and compare it with the same key on cinga.com.tr and with what a witness has pinned; a later change to this file is visible in the git history.

## Rotation

If the key is ever replaced, the new key is added here **beside** the old one with its start date, and the old one stays listed with the date it stopped signing. A key is never silently overwritten; an entry that disappears without a dated successor is a reason to ask.

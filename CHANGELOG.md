# Changelog

Versions follow the format version in `SPEC.md` (0.x = draft: a change may still break compatibility; every change is listed here).

## Unreleased
- `KEYS.md`: the checkpoint signing public key (`cinga.com.tr/integrity`, key id `d92d6e40`).

## 0.1 - 2026-12-18
- Specification: block record (v0 and v1), anchoring formulas, evidence bundle, verification steps, limits, raw-packet commitment.
- Reference verifiers: Python (standard library) and JavaScript (browser page, Node CLI, library).
- Signed checkpoints (C2SP signed note, Ed25519) and a reference witness (`witness/witness.js`).
- Test vectors for blocks (v0, v1), the Merkle tree, the root file and checkpoints.

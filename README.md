# Cinga Integrity Format

An open format and an offline verifier for **tamper-evident measurement records**.

Cinga energy analyzers send measurements that are stored as a per-device hash chain. The heads of all chains are combined into a Merkle tree, and the tree's root is stamped by Bitcoin (hourly, [OpenTimestamps](https://opentimestamps.org)) and by an RFC 3161 time-stamping authority (daily). This repository holds:

| | |
|---|---|
| [`SPEC.md`](SPEC.md) | The format (version 0.1): block records, hash rules, Merkle tree, evidence bundle, what it proves and what it does not. |
| [`verifier/integrity_verify.py`](verifier/integrity_verify.py) | Reference verifier. Python standard library only; works offline. |
| [`verifier-js/`](verifier-js) | The same verifier in JavaScript, no dependencies: `index.html` (drop a file, it is checked in the page, nothing is uploaded), `cli.js` for Node, `integrity-verify.js` as a library. |
| [`witness/witness.js`](witness) | Reference **witness**: keeps a copy of the signed checkpoints, cosigns them, reports a conflict if a slot ever shows another root (SPEC.md section 8). Node, no dependencies. |
| [`vectors/vectors.json`](vectors/vectors.json) | Test vectors (synthetic device) for anyone writing another implementation. |

## Verify an evidence bundle

```
python3 verifier/integrity_verify.py evidence.json            # checks everything that can run offline
python3 verifier/integrity_verify.py evidence.json --ots      # also runs `ots verify` when the OpenTimestamps client is installed
```

Exit code `0`: every check that could run passed. `1`: a check failed. `2`: the file could not be read.

The verifier checks block hashes, links and the proof rule, then each stamp's Merkle path up to its root, and that the `.ots` proof / RFC 3161 token commits to that root. **The Bitcoin block header and the TSA signature are not trusted to this tool**: `ots verify` asks Bitcoin, and `openssl ts -verify` checks the TSA with its published CA bundle (the printed commands show how).

```
node verifier-js/cli.js evidence.json        # Node 18+
open verifier-js/index.html                    # or drag the file onto the page in a browser
node --test verifier-js/integrity-verify.test.js
```

The JavaScript verifier checks everything the Python one does, with one difference: the proof rule of format-0 blocks needs Python's float formatting and is skipped (the report says so); format-1 blocks are checked completely.

## What this proves, and what it does not

It shows that the exported records were **not altered since the stamped time**: an edit anywhere changes the hashes forward and breaks the stamped head. It does **not** show that the measurements were true, that a packet really came from the device, or that the stamp has any legal evidentiary value (it is not a qualified electronic time stamp). A chain rewritten before its first stamp cannot be detected by this format.

## Witnesses

The signing key is published in [`KEYS.md`](KEYS.md). An independent party (a university, an engineering body, a utility) can run a witness: it pins the operator's public key, keeps its own log of the checkpoints it sees and cosigns them. See SPEC.md section 8 and `node witness/witness.js` (header of the file). If you would like to act as a witness, open an issue.

## Status

Version 0.1, a first public draft: the format may still change before 1.0. Issues and pull requests are welcome, in particular independent implementations (the Python and JavaScript verifiers are the reference).

## License

MIT, see [`LICENSE`](LICENSE).

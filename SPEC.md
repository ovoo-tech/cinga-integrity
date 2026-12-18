# Cinga Integrity Format - specification v0.1 (draft)

Goal: anyone (a customer, an auditor, another company) can check - offline, without trusting or calling the operator - that (1) a set of exported blocks forms an unbroken chain, (2) the chain's head was included in a Merkle tree, and (3) that tree's root was stamped by Bitcoin (OpenTimestamps) and/or an RFC 3161 time-stamping authority. **It does not prove the measurements were true** or that a packet came from the device (see section 5).

Test vectors: [`vectors/vectors.json`](vectors/vectors.json). Reference verifier: [`verifier/integrity_verify.py`](verifier/integrity_verify.py).

## 1. The block record (v0, the original format)

A stored block is the row `{ID, Device_ID, Index, Block, Proof_Code, Previous_Hash, Create_Time}`. `Block` = `{TimeStamp, Device{ID, IMEI, ICCID, Device_IP, Status?}, Connection{}, Environment{}, Energy{}}` (measurement values after calibration/synthesis - **customer data**).

**Hashed text.** `T(b) = json.dumps(b, sort_keys=True)` of the block record with `None` fields omitted and `Create_Time` as an ISO-8601 UTC string (`YYYY-MM-DDTHH:MM:SS.ffffffZ`, the writer's JSON mode decides, not the database). Python's default separators `", "` / `": "` and `ensure_ascii=True` apply. Floats are Python `repr` (`25.0`, `1e-05`).

**Block hash.** `H(b) = SHA-256(T(b))`, lowercase hex. Block `n+1` carries `Previous_Hash = H(block n)`; genesis is `Index 0`, `Previous_Hash "0"`.

**Proof rule.** For block `n` with previous proof `p_prev`: `SHA-256(str(Proof_Code^2 - p_prev^2 + Index) + json.dumps(Block, sort_keys=True))` starts with `"0"`. (A cheap sanity rule, not security - the chain's strength is the links plus the external stamps.)

### Portability problem (real, decided here)
`T(b)` is a Python serialization: another language cannot reliably re-create `25.0` / `1e-05` / key escaping from parsed JSON. **The format therefore ships the exact text that was hashed** (`Hashed_Text`) next to each parsed block, and a verifier hashes *that text* and reads `Previous_Hash`, `Index`, `Proof_Code` out of it. Only the proof rule needs the serialization of `Block` - the reference verifier is Python (`json.dumps`); other languages must replicate Python float repr (documented, vectors provided) or skip the proof rule (it adds nothing to the chain's integrity). New chains may later use a language-neutral canonical form (RFC 8785 JCS) as format **v1**; **existing chains are never recomputed** (one `format_version` per chain segment, v0 = today).

## 2. Anchoring formulas
- Leaf: `SHA-256(0x00 || device_id || 0x00 || head_index || 0x00 || head_hash)` (`head_index` decimal ASCII, `head_hash` hex ASCII).
- Node: `SHA-256(0x01 || left || right)` over the raw 32-byte hashes; an odd node is carried up unchanged; leaves ordered by device id.
- Merkle path: `[{Side: "L"|"R" (where the sibling sits), Hash}]`, folded from the leaf up.
- Daily RFC 3161: the root's SHA-256 digest is stamped by the TSA (DigiCert). Hourly Bitcoin: `anchor.txt` = the root as 64 lowercase hex chars, no newline; OpenTimestamps `.ots` proof. `ots verify` checks it against Bitcoin.

## 3. Evidence bundle ("cinga-integrity-evidence", format_version 0.1)
One JSON file a customer can keep. It contains measurement values, so it is handed to the device's owner and never published:
```
{ "Format": "cinga-integrity-evidence", "Format_Version": "0.1",
  "Device_ID": "...", "Generated_At": "...",
  "Blocks": [ { "Index": n, "Format_Version": 0 | 1, "Hashed_Text": "...", "Hash": "..." }, ... ],   // a contiguous segment, ascending
  "Anchors": [ { "Kind": "OTS", "Slot": "...", "Status": "PENDING" | "CONFIRMED", "Bitcoin_Height": h | null,
                 "Root": "...", "Leaf": {"Head_Index": i, "Leaf_Hash": "..."}, "Merkle_Path": [{"Side": "L"|"R", "Hash": "..."}],
                 "Root_File_Name": "anchor.txt", "Root_File": "<root hex>", "Proof_Base64": "<.ots file>" },
               { "Kind": "RFC3161", "Day": "...", "Provider": "...", "Anchored_At": "...", "Root": "...",
                 "Leaf": {"Head_Index": i, "Leaf_Hash": "..."}, "Merkle_Path": [...], "Token_Base64": "<TSA reply>", "Digest_Hex": "<root hex>" } ],
  "Limits": "...", "Hash_Rules": { "0": "...", "1": "..." } }
```
A *segment* is any contiguous run; to tie it to a stamp it must reach the stamped `Head_Index` (or the verifier follows `Previous_Hash` forward from the segment's last block to the stamped head - then that stretch must be included too).

## 4. Verification steps (what the reference verifier does, offline)
1. For each block: `Hash = SHA-256(Hashed_Text)`; parse the text; `Index` strictly +1; `Previous_Hash == Hash(previous block)`; (optional) the proof rule.
2. For each anchor: head hash of the stamped `Head_Index` == `Hash` of that block -> leaf -> fold the path -> equals `Root`.
3. OTS: write `Root` as `anchor.txt`, the proof as `anchor.txt.ots`, run the OpenTimestamps verification (needs a Bitcoin node or explorer - the verifier shows the attested block height/time, it never trusts Cinga for it). RFC 3161: digest check + signature against the TSA's published CA bundle (openssl).
4. Print a plain report: what was checked, what was not, and the limit sentence from "What it proves".

## 5. What it proves (and does not)
Proves: the exported records were not altered since the stamped time (an edit anywhere changes the hashes forward and breaks the stamped head), and the chain existed by the stamp's time. Does **not** prove: the measurements are true, that a packet came from the device (MQTT per-device credentials identify devices; HTTP ingest is unauthenticated), or legal evidentiary value (not a qualified 5070 timestamp). A chain rewritten **before** its first stamp is not detectable by this format.

## 6. Raw packets and reports
A **raw device packet cannot be hashed into a block**: between ingest and the block there are calibration, CT/VT ratios and synthesis rules , so block content is not the raw bytes. Therefore what a third party can verify is the **block record exported by the operator** (a downloaded block, an evidence bundle or a report annex): hash it, follow it to a stamp. "Upload a report and have it verified" = the verifier (or a Cinga page) recomputes the hashes from the supplied export; it says nothing about the raw packet. From format v1 on the block carries a raw-packet commitment (`Packet_Hash`, below).

## 7. Format v1 (new blocks)

Format v1 removes the dependence on a Python serialization and on a database id. Each block states its own `Format_Version` (absent or 0 = v0); a chain may mix them: the **first v1 block links to a v0 block with v0's formula** (a link's `Previous_Hash` is the previous block's hash in the previous block's own format).

- `record = {Block, Create_Time, Device_ID, Format: 1, Index, Previous_Hash, Proof_Code}`; `Create_Time` = UTC `YYYY-MM-DDTHH:MM:SS.ffffffZ`. No database id.
- Hashed text = the record as RFC 8785 (JCS) JSON, numbers formatted ES6-style. Hash = `SHA-256(b"CINGA-BLOCK-V1\x00" || hashed_text)`, lowercase hex.
- Proof rule: `SHA-256(str(Proof_Code^2 - previous_proof^2 + Index) || JCS(Block))` starts with `"0"`.
- `Block.Packet_Hash` (optional) = SHA-256 of the raw packet text exactly as received and stored; it is the commitment to what the device sent.

## 8. Signed checkpoints and witnesses

A **checkpoint** is the Merkle root of one stamp (the hourly OpenTimestamps one, or the daily RFC 3161 one) as a [C2SP signed note](https://c2sp.org/signed-note), signed with an Ed25519 key. It contains only hashes: no device, organization or measurement.

```
cinga-integrity/hourly            <- origin: cinga-integrity/hourly | cinga-integrity/daily
12                                <- number of leaves in the stamped tree
W+5AjmEZaJRK5BMR5fTuINRiuPcj4pvt  <- the root, base64 of the 32 bytes (the same root the stamp commits to)
time 2026-12-18T09:00:00Z         <- the slot (hourly) or the time the TSA stamped (daily), UTC
                                  <- blank line
— cinga.example <base64>          <- one signature line per signer: em dash, name, base64( 4-byte key id || 64-byte Ed25519 signature over the four lines above, final newline included )
```

Key id = first 4 bytes of `SHA-256(name || "\n" || 0x01 || 32-byte public key)`. Test vector with a cosigned note: `vectors/vectors.json`, key `checkpoint`.

A **witness** is an independent party. It fetches the checkpoint, checks the operator's signature against a public key it pinned, writes `(origin, time, size, root)` to its own append-only log, and adds its own signature line over the same four lines (a cosignature). If the operator ever shows another root for a slot the witness already logged, the witness reports a conflict instead of recording it. What the witness adds: a customer can ask the witness, not the operator, which root existed at that time. It does not make the measurements true, and it does not replace the Bitcoin and RFC 3161 stamps; it makes a rewritten history show up in a place the operator does not control. The reference witness is [`witness/witness.js`](witness/witness.js).

The roots of different slots are independent trees (each covers the chains that changed in that hour), so there is no consistency proof between checkpoints, only "this slot had this root".

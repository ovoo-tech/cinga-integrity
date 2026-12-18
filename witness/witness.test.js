"use strict";
// node --test tools/integrity_witness/witness.test.js
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const W = require("./witness.js");

const candidates = [path.join(__dirname, "..", "vectors", "vectors.json"), path.join(__dirname, "..", "..", "docs", "integrity_format_vectors.json")];
const v = JSON.parse(fs.readFileSync(candidates.find(fs.existsSync), "utf8")).checkpoint;
const trusted = { [v.signer]: Buffer.from(v.signer_public_hex, "hex"), [v.witness]: Buffer.from(v.witness_public_hex, "hex") };

test("Python-signed notes verify here, and the public keys derive from the seeds", () => {
	assert.deepEqual(W.verify(v.note, trusted), [v.signer]);
	assert.deepEqual(W.verify(v.cosigned_note, trusted), [v.signer, v.witness]);
	assert.equal(W.publicRaw(Buffer.from(v.signer_seed_hex, "hex")).toString("hex"), v.signer_public_hex);
});

test("cosigning reproduces the Python cosignature byte for byte (Ed25519 is deterministic)", () => {
	assert.equal(W.cosign(v.note, v.witness, Buffer.from(v.witness_seed_hex, "hex")), v.cosigned_note);
});

test("a changed body, a wrong key or an untrusted name is not a valid signature", () => {
	assert.deepEqual(W.verify(v.note.replace("\n3\n", "\n4\n"), trusted), []);
	assert.deepEqual(W.verify(v.note, { [v.signer]: trusted[v.witness] }), []);
	assert.deepEqual(W.verify(v.note, { other: trusted[v.signer] }), []);
});

test("the body is read back", () => {
	assert.deepEqual(W.readBody(W.parse(v.note).body), { origin: "cinga-integrity/hourly", size: 3, root: v.root_hex, time: "2026-12-18T09:00:00Z" });
});

test("the witness log keeps the first root per slot and raises on a different one", () => {
	const log = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "witness-")), "log.jsonl");
	const entry = { origin: "cinga-integrity/hourly", size: 3, root: "aa".repeat(32), time: "2026-12-18T09:00:00Z" };
	assert.equal(W.remember(log, entry), "NEW");
	assert.equal(W.remember(log, entry), "SAME");
	assert.equal(W.remember(log, { ...entry, time: "2026-12-18T10:00:00Z", root: "bb".repeat(32) }), "NEW");
	assert.throws(() => W.remember(log, { ...entry, root: "cc".repeat(32) }), (error) => error.conflict === true && error.message.includes("CONFLICT"));
	assert.equal(fs.readFileSync(log, "utf8").split("\n").filter(Boolean).length, 2);
});

test("malformed notes are refused", () => {
	for (const bad of ["", "no blank line\n", v.note.replace("—", "-"), v.body + "\n"]) assert.throws(() => W.parse(bad));
});

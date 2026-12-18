"use strict";
// node --test tools/integrity_verify_js   (vectors: ../../docs/integrity_format_vectors.json here, vectors/vectors.json in the public repository)
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { verify, jcs, blockHash, leafHash, fold } = require("./integrity-verify.js");

const candidates = [path.join(__dirname, "..", "vectors", "vectors.json"), path.join(__dirname, "..", "..", "docs", "integrity_format_vectors.json")];
const vectors = JSON.parse(fs.readFileSync(candidates.find(fs.existsSync), "utf8"));
const DEVICE = vectors.device_id;
const sha = (bytes) => crypto.createHash("sha256").update(bytes).digest("hex");
const v0 = () => vectors.blocks.map((b) => ({ Index: b.index, Format_Version: 0, Hashed_Text: b.hashed_text, Hash: b.sha256 }));
const v1 = () => vectors.v1.blocks.map((b, i) => ({ Index: b.record.Index, Format_Version: 1, Hashed_Text: b.hashed_text, Hash: b.sha256 }));
const bundle = (blocks, anchors = []) => ({ Format: "cinga-integrity-evidence", Format_Version: "0.1", Device_ID: DEVICE, Blocks: blocks, Anchors: anchors });
const statuses = (report) => report.lines.map((l) => l.status);

test("jcs reproduces every v1 vector text and hash", async () => {
	for (const b of vectors.v1.blocks) {
		assert.equal(jcs(b.record), b.hashed_text);
		assert.equal(await blockHash(1, b.hashed_text), b.sha256);
	}
});

test("format-0 blocks: hash + links verify, the proof rule is said to be skipped", async () => {
	const report = await verify(bundle(v0()));
	assert.equal(report.failed, false);
	assert.ok(report.lines.some((l) => l.status === "NOTE" && l.message.includes("proof rule")));
});

test("format-1 chain verifies including the proof rule", async () => {
	const report = await verify(bundle(v1()));
	assert.equal(report.failed, false, report.text);
	assert.ok(!report.lines.some((l) => l.message.includes("proof rule") && l.status === "NOTE"));
});

test("a changed character, a missing block and a swapped order are all caught", async () => {
	for (const make of [
		() => { const b = v1(); b[1].Hashed_Text = b[1].Hashed_Text.replace("26", "27"); return b; },
		() => { const b = v1(); b.splice(1, 1); return b; },
		() => { const b = v1(); b.reverse(); return b; },
		() => { const b = v0(); b[1].Hash = b[0].Hash; return b; },
	]) assert.equal((await verify(bundle(make()))).failed, true);
});

test("a v1 proof rule violation is caught", async () => {
	const b = v1();
	const record = JSON.parse(b[2].Hashed_Text);
	record.Proof_Code += 1;
	b[2].Hashed_Text = jcs(record);
	b[2].Hash = await blockHash(1, b[2].Hashed_Text);
	const report = await verify(bundle(b));
	assert.equal(report.failed, true);
});

test("leaf -> Merkle path -> root of the vectors", async () => {
	const head = vectors.blocks[vectors.blocks.length - 1];
	const leaf = await leafHash(DEVICE, head.index, head.sha256);
	const leaves = vectors.merkle.leaves;
	assert.ok(leaves.includes(leaf), "the vector leaf is one of the Merkle leaves");
	assert.equal(await fold(leaf, vectors.merkle.path_for_AA00000000000001), vectors.merkle.root);
});

test("stamps: path, OTS header and RFC 3161 digest are checked; a bad path or digest fails", async () => {
	const head = vectors.blocks[vectors.blocks.length - 1];
	const leaf = await leafHash(DEVICE, head.index, head.sha256);
	const root = vectors.merkle.root;
	const magic = Buffer.from([0x00, 0x4f, 0x70, 0x65, 0x6e, 0x54, 0x69, 0x6d, 0x65, 0x73, 0x74, 0x61, 0x6d, 0x70, 0x73, 0x00, 0x00, 0x50, 0x72, 0x6f, 0x6f, 0x66, 0x00, 0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94]);
	const ots = Buffer.concat([magic, Buffer.from([1, 0x08]), Buffer.from(sha(Buffer.from(root)), "hex"), Buffer.from([0xf0, 0x00])]);
	const common = { Leaf: { Head_Index: head.index, Leaf_Hash: leaf }, Merkle_Path: vectors.merkle.path_for_AA00000000000001, Root: root };
	const good = [
		{ ...common, Kind: "OTS", Slot: "s", Status: "CONFIRMED", Bitcoin_Height: 1, Root_File: root, Proof_Base64: ots.toString("base64") },
		{ ...common, Kind: "RFC3161", Day: "d", Digest_Hex: root, Token_Base64: Buffer.concat([Buffer.from("tsr"), Buffer.from(root, "hex"), Buffer.from("end")]).toString("base64") },
	];
	const report = await verify(bundle(v0(), good));
	assert.equal(report.failed, false, report.text);
	assert.equal(statuses(report).filter((s) => s === "PASS").length, 5);
	const badPath = JSON.parse(JSON.stringify(good)); badPath[0].Merkle_Path[0].Hash = "00".repeat(32);
	assert.equal((await verify(bundle(v0(), badPath))).failed, true);
	const badOts = JSON.parse(JSON.stringify(good)); badOts[0].Root_File = "00".repeat(32);
	assert.equal((await verify(bundle(v0(), badOts))).failed, true);
	const badToken = JSON.parse(JSON.stringify(good)); badToken[1].Token_Base64 = Buffer.from("nothing here").toString("base64");
	assert.equal((await verify(bundle(v0(), badToken))).failed, true);
});

test("not an evidence file", async () => {
	assert.equal((await verify({ Format: "other" })).failed, true);
	assert.equal((await verify(null)).failed, true);
});

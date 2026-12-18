/* Cinga Integrity Format verifier (JavaScript, v0.1) - checks an evidence bundle OFFLINE in a browser or in Node (>= 18), no dependencies.
 *
 *   const result = await CingaIntegrity.verify(bundleObject);   // { failed, lines: [{status, message}], text }
 *
 * The same checks as the Python reference verifier (SPEC.md section 4): block hashes, links and the proof rule; every stamp's leaf and
 * Merkle path; that the .ots proof / the RFC 3161 token commits to the stamped root. It does NOT ask Bitcoin and does NOT check the TSA's
 * signature (`ots verify` / `openssl ts -verify` do). It does not show the measurements were true, that a packet came from the device, or
 * legal evidentiary value. One difference: the proof rule of format-0 blocks needs Python's float formatting, so it is skipped here (said
 * in the report); format-1 blocks are fully checked. License: MIT. */
(function (root, factory) {
	if (typeof module === "object" && module.exports) module.exports = factory();
	else root.CingaIntegrity = factory();
})(typeof self !== "undefined" ? self : this, function () {
	"use strict";
	const LIMIT_TEXT = "These checks show the records were not altered since the stamped time. They do not show the measurements were true, that a packet came from the device, or legal evidentiary value.";
	const OTS_MAGIC = [0x00, 0x4f, 0x70, 0x65, 0x6e, 0x54, 0x69, 0x6d, 0x65, 0x73, 0x74, 0x61, 0x6d, 0x70, 0x73, 0x00, 0x00, 0x50, 0x72, 0x6f, 0x6f, 0x66, 0x00, 0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94];
	const encoder = new TextEncoder();

	const subtle = () => {
		const c = typeof globalThis !== "undefined" && globalThis.crypto && globalThis.crypto.subtle ? globalThis.crypto : require("node:crypto").webcrypto;
		return c.subtle;
	};
	const hex = (bytes) => Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");
	const unhex = (text) => { if (!/^([0-9a-fA-F]{2})*$/.test(text)) throw new Error("not hex"); return Uint8Array.from(text.match(/../g) || [], (h) => parseInt(h, 16)); };
	const concat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let at = 0; for (const p of parts) { out.set(p, at); at += p.length; } return out; };
	const sha256 = async (bytes) => new Uint8Array(await subtle().digest("SHA-256", bytes));
	const sha256Hex = async (bytes) => hex(await sha256(bytes));
	const fromBase64 = (text) => {
		if (typeof atob === "function") return Uint8Array.from(atob(text.replace(/\s+/g, "")), (c) => c.charCodeAt(0));
		return new Uint8Array(Buffer.from(text, "base64"));
	};

	/* RFC 8785 (JCS): ES6 number formatting and string escaping are JSON.stringify's own; keys sort by UTF-16 code units (the default sort). */
	function jcs(value) {
		if (value === null) return "null";
		if (typeof value === "number") { if (!Number.isFinite(value)) throw new Error("NaN / Infinity"); return JSON.stringify(value); }
		if (typeof value === "boolean" || typeof value === "string") return JSON.stringify(value);
		if (Array.isArray(value)) return "[" + value.map(jcs).join(",") + "]";
		if (typeof value === "object") return "{" + Object.keys(value).sort().map((k) => JSON.stringify(k) + ":" + jcs(value[k])).join(",") + "}";
		throw new Error("cannot write " + typeof value);
	}

	const blockHash = (version, text) => sha256Hex(version === 1 ? concat(encoder.encode("CINGA-BLOCK-V1\0"), encoder.encode(text)) : encoder.encode(text));
	const leafHash = (deviceId, index, headHash) => sha256Hex(concat(Uint8Array.of(0), encoder.encode(deviceId + "\0" + index + "\0" + headHash)));
	async function fold(leaf, path) {
		let current = leaf;
		for (const step of path) {
			const sibling = unhex(step.Hash), mine = unhex(current);
			current = await sha256Hex(concat(Uint8Array.of(1), step.Side === "L" ? concat(sibling, mine) : concat(mine, sibling)));
		}
		return current;
	}
	async function proofOk(proof, previousProof, index, block) {
		for (const n of [proof, previousProof, index]) if (!Number.isSafeInteger(n)) throw new Error("proof numbers beyond 2^53");
		const exponent = BigInt(proof) ** 2n - BigInt(previousProof) ** 2n + BigInt(index);
		return (await sha256Hex(encoder.encode(String(exponent) + jcs(block)))).startsWith("0");
	}
	function indexOfBytes(haystack, needle) {
		outer: for (let i = 0; i + needle.length <= haystack.length; i++) { for (let j = 0; j < needle.length; j++) if (haystack[i + j] !== needle[j]) continue outer; return i; }
		return -1;
	}
	async function otsCommitsTo(proof, rootFile) {
		if (proof.length < OTS_MAGIC.length + 34 || OTS_MAGIC.some((b, i) => proof[i] !== b)) return false;
		const rest = proof.subarray(OTS_MAGIC.length), digest = await sha256(rootFile);
		return rest[0] === 1 && rest[1] === 0x08 && digest.every((b, i) => rest[2 + i] === b);
	}

	class Report {
		constructor() { this.lines = []; this.failed = false; }
		ok(message) { this.lines.push({ status: "PASS", message }); }
		fail(message) { this.lines.push({ status: "FAIL", message }); this.failed = true; }
		note(message) { this.lines.push({ status: "NOTE", message }); }
		get text() { return this.lines.map((l) => `[${l.status}] ${l.message}`).join("\n") + `\nRESULT: ${this.failed ? "FAILED" : "every check that could run passed"}\n${LIMIT_TEXT}`; }
	}

	async function verifyBlocks(bundle, report) {
		const blocks = bundle.Blocks || [], hashes = new Map();
		if (!blocks.length) { report.fail("The bundle has no blocks."); return hashes; }
		let previous = null, previousProof = null, skippedProofs = 0;
		for (const block of blocks) {
			const index = block.Index, version = block.Format_Version === undefined ? 0 : block.Format_Version, text = block.Hashed_Text;
			if ((version !== 0 && version !== 1) || typeof text !== "string") { report.fail(`Block ${index}: unknown format version or missing Hashed_Text.`); return hashes; }
			const computed = await blockHash(version, text);
			if (computed !== block.Hash) { report.fail(`Block ${index}: SHA-256 of Hashed_Text is ${computed.slice(0, 16)}..., the bundle says ${String(block.Hash).slice(0, 16)}...`); return hashes; }
			let record;
			try { record = JSON.parse(text); } catch (e) { report.fail(`Block ${index}: Hashed_Text is not JSON.`); return hashes; }
			if (record.Index !== index || record.Device_ID !== bundle.Device_ID) { report.fail(`Block ${index}: the text names another index or device.`); return hashes; }
			if (previous === null) {
				if (index === 0 && record.Previous_Hash !== "0") { report.fail('Block 0: the genesis block must have Previous_Hash "0".'); return hashes; }
			} else {
				if (index !== previous + 1) { report.fail(`Index gap: block ${previous} is followed by block ${index}.`); return hashes; }
				if (record.Previous_Hash !== hashes.get(previous)) { report.fail(`Block ${index}: Previous_Hash does not equal the hash of block ${previous}.`); return hashes; }
				if (version === 1) {
					try { if (!(await proofOk(record.Proof_Code, previousProof, index, record.Block))) { report.fail(`Block ${index}: the proof rule fails.`); return hashes; } }
					catch (e) { report.fail(`Block ${index}: the proof rule could not be evaluated (${e.message}).`); return hashes; }
				} else skippedProofs++;
			}
			hashes.set(index, computed); previous = index; previousProof = record.Proof_Code;
		}
		report.ok(`${blocks.length} blocks (${blocks[0].Index}..${blocks[blocks.length - 1].Index}): every hash matches its text and every link holds.`);
		if (skippedProofs) report.note(`${skippedProofs} format-0 block(s): the proof rule needs Python's float formatting and was not checked here (the chain links and hashes were); use the Python verifier for it.`);
		return hashes;
	}

	async function verifyAnchors(bundle, hashes, report) {
		const anchors = bundle.Anchors || [];
		if (!anchors.length) { report.note("The bundle carries no external stamps - the chain links are checked, but nothing ties them to a point in time."); return; }
		for (const anchor of anchors) {
			const leaf = anchor.Leaf || {}, label = `${anchor.Kind} stamp ${anchor.Slot || anchor.Day}`, head = hashes.get(leaf.Head_Index);
			if (head === undefined) { report.fail(`${label}: the stamped head (block ${leaf.Head_Index}) is not among the verified blocks.`); continue; }
			const computed = await leafHash(bundle.Device_ID, leaf.Head_Index, head);
			if (computed !== leaf.Leaf_Hash) { report.fail(`${label}: the leaf computed from block ${leaf.Head_Index} differs from the stamped leaf - the block was changed after the stamp.`); continue; }
			let root;
			try { root = await fold(computed, anchor.Merkle_Path || []); } catch (e) { report.fail(`${label}: the Merkle path is malformed.`); continue; }
			if (root !== anchor.Root) { report.fail(`${label}: the Merkle path does not lead to the stamped root.`); continue; }
			report.ok(`${label}: block ${leaf.Head_Index} is in the stamped Merkle root.`);
			if (anchor.Kind === "OTS") await checkOts(anchor, label, report);
			else if (anchor.Kind === "RFC3161") checkRfc3161(anchor, label, report);
		}
	}

	async function checkOts(anchor, label, report) {
		let proof, rootFile;
		try { proof = fromBase64(anchor.Proof_Base64); rootFile = encoder.encode(anchor.Root_File); } catch (e) { report.fail(`${label}: the proof or root file is missing.`); return; }
		if (anchor.Root_File !== anchor.Root || !(await otsCommitsTo(proof, rootFile))) { report.fail(`${label}: the .ots proof does not commit to this root file.`); return; }
		const state = anchor.Status === "CONFIRMED" ? `Bitcoin height ${anchor.Bitcoin_Height}` : "still waiting for Bitcoin (PENDING)";
		report.ok(`${label}: the .ots proof commits to the root (${state}).`);
		report.note(`${label}: to check it against Bitcoin save Root_File as anchor.txt and Proof_Base64 decoded as anchor.txt.ots, then run: ots verify anchor.txt.ots`);
	}

	function checkRfc3161(anchor, label, report) {
		let token, digest;
		try { token = fromBase64(anchor.Token_Base64); digest = unhex(anchor.Digest_Hex); } catch (e) { report.fail(`${label}: the token or digest is missing.`); return; }
		if (indexOfBytes(token, digest) < 0) { report.fail(`${label}: the timestamp token does not contain the stamped digest.`); return; }
		report.ok(`${label}: the token contains the stamped digest.`);
		report.note(`${label}: the TSA's signature is yours to check: save the token and run  openssl ts -verify -digest ${anchor.Digest_Hex} -in reply.tsr -CAfile <the TSA's CA bundle>.pem`);
	}

	async function verify(bundle) {
		const report = new Report();
		if (!bundle || bundle.Format !== "cinga-integrity-evidence") { report.fail("This is not a cinga-integrity-evidence file."); return report; }
		const hashes = await verifyBlocks(bundle, report);
		if (!report.failed) await verifyAnchors(bundle, hashes, report);
		return report;
	}

	return { verify, jcs, blockHash, leafHash, fold, LIMIT_TEXT };
});

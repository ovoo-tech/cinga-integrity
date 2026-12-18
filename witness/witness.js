#!/usr/bin/env node
/* Cinga integrity WITNESS (reference, v0.1) - keeps a copy of Cinga's signed checkpoints and cosigns them. Node >= 18, no dependencies.
 *
 * A checkpoint is a C2SP signed note (SPEC.md section 8) carrying the Merkle root of one hourly / daily stamp. A witness is an independent
 * party (a university, an engineering body, a utility) that
 *   1. fetches the checkpoint, checks Cinga's Ed25519 signature against the public key it pinned,
 *   2. writes (origin, time, size, root) to its OWN append-only log, and refuses to go on if it ever sees another root for the same origin + time,
 *   3. adds its own signature line (cosign) - a customer can then ask the witness, not Cinga, which root existed at that time.
 * If Cinga later rewrote history, the root it shows would differ from the one in the witness's log.
 *
 *   node witness.js verify NOTE_FILE --trust name=PUBLIC_HEX [--trust ...]
 *   node witness.js watch --url URL --origin hourly|daily --trust cinga=PUBLIC_HEX --log witness-log.jsonl --name my.witness --seed-file seed.hex [--at SLOT]
 *   node witness.js keygen --name my.witness      (prints a new seed and the public key, hex)
 * Exit: 0 ok, 1 invalid / signature failed, 2 usage or I/O, 3 CONFLICT (the same slot shows a different root than the log).  License: MIT. */
"use strict";
const crypto = require("node:crypto");
const fs = require("node:fs");

const DASH = "—";
const ORIGINS = ["cinga-integrity/hourly", "cinga-integrity/daily"];
const PUB_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const PRIV_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

const publicKey = (raw) => crypto.createPublicKey({ key: Buffer.concat([PUB_PREFIX, raw]), format: "der", type: "spki" });
const privateKey = (seed) => crypto.createPrivateKey({ key: Buffer.concat([PRIV_PREFIX, seed]), format: "der", type: "pkcs8" });
const publicRaw = (seed) => crypto.createPublicKey(privateKey(seed)).export({ format: "der", type: "spki" }).subarray(-32);
const keyId = (name, pub) => crypto.createHash("sha256").update(Buffer.concat([Buffer.from(name + "\n\x01", "utf8"), pub])).digest().subarray(0, 4);

function parse(note) {
	const at = note.indexOf("\n\n");
	if (at < 0 || at + 2 >= note.length) throw new Error("not a signed note: no blank line before the signatures");
	const body = note.slice(0, at + 1), signatures = [];
	for (const line of note.slice(at + 2).split("\n").filter((l) => l !== "")) {
		if (!line.startsWith(DASH + " ")) throw new Error("a signature line must start with an em dash");
		const cut = line.lastIndexOf(" "), name = line.slice(2, cut), raw = Buffer.from(line.slice(cut + 1), "base64");
		if (!name || raw.length !== 68) throw new Error("a signature line is: em dash, name, base64 of 4 + 64 bytes");
		signatures.push({ name, id: raw.subarray(0, 4), signature: raw.subarray(4) });
	}
	if (!signatures.length) throw new Error("no signature");
	return { body, signatures };
}

function readBody(body) {
	const lines = body.replace(/\n$/, "").split("\n");
	if (lines.length < 4 || !ORIGINS.includes(lines[0]) || !lines[3].startsWith("time ")) throw new Error("not a Cinga checkpoint body");
	return { origin: lines[0], size: Number(lines[1]), root: Buffer.from(lines[2], "base64").toString("hex"), time: lines[3].slice(5) };
}

/* the names whose signature holds, for trusted = { name: Buffer(32) } */
function verify(note, trusted) {
	const { body, signatures } = parse(note), valid = [];
	for (const s of signatures) {
		const pub = trusted[s.name];
		if (!pub || !keyId(s.name, pub).equals(s.id)) continue;
		if (crypto.verify(null, Buffer.from(body, "utf8"), publicKey(pub), s.signature)) valid.push(s.name);
	}
	return valid;
}

function cosign(note, name, seed) {
	const { body } = parse(note), key = privateKey(seed);
	const signature = crypto.sign(null, Buffer.from(body, "utf8"), key);
	return note + `${DASH} ${name} ${Buffer.concat([keyId(name, publicRaw(seed)), signature]).toString("base64")}\n`;
}

/* the witness's own log: one JSON object per line. Returns "NEW" (appended), "SAME" (seen before) or throws on a conflict. */
function remember(logPath, entry) {
	const lines = fs.existsSync(logPath) ? fs.readFileSync(logPath, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)) : [];
	const earlier = lines.find((l) => l.origin === entry.origin && l.time === entry.time);
	if (earlier) {
		if (earlier.root !== entry.root || earlier.size !== entry.size) {
			const error = new Error(`CONFLICT: ${entry.origin} at ${entry.time} was root ${earlier.root} (size ${earlier.size}) in this log, now shows ${entry.root} (size ${entry.size})`);
			error.conflict = true;
			throw error;
		}
		return "SAME";
	}
	fs.appendFileSync(logPath, JSON.stringify({ ...entry, seen_at: new Date().toISOString() }) + "\n");
	return "NEW";
}

function options(args) {
	const out = { trust: {}, rest: [] };
	for (let i = 0; i < args.length; i++) {
		if (args[i] === "--trust") { const [name, hex] = args[++i].split("="); out.trust[name] = Buffer.from(hex, "hex"); }
		else if (args[i].startsWith("--")) out[args[i].slice(2)] = args[++i];
		else out.rest.push(args[i]);
	}
	return out;
}

async function main(argv) {
	const [command, ...args] = argv, o = options(args);
	try {
		if (command === "keygen") {
			const seed = crypto.randomBytes(32);
			console.log(`name: ${o.name || "my.witness"}\nseed (secret, keep it): ${seed.toString("hex")}\npublic: ${publicRaw(seed).toString("hex")}`);
			return 0;
		}
		if (command === "verify") {
			const note = fs.readFileSync(o.rest[0], "utf8"), valid = verify(note, o.trust), info = readBody(parse(note).body);
			console.log(`${info.origin}  size ${info.size}  root ${info.root}  time ${info.time}\nvalid signatures: ${valid.length ? valid.join(", ") : "none"}`);
			return valid.length ? 0 : 1;
		}
		if (command === "watch") {
			if (!o.url || !o.log || !o.name || !o["seed-file"]) { console.error("watch needs --url --trust --log --name --seed-file"); return 2; }
			const seed = Buffer.from(fs.readFileSync(o["seed-file"], "utf8").trim(), "hex");
			const response = await fetch(`${o.url}?origin=${o.origin || "hourly"}${o.at ? "&at=" + encodeURIComponent(o.at) : ""}`);
			if (!response.ok) { console.error(`the checkpoint answered ${response.status}`); return 2; }
			const note = await response.text(), valid = verify(note, o.trust);
			if (!valid.length) { console.error("no valid signature from a trusted key - not recorded"); return 1; }
			const info = readBody(parse(note).body), state = remember(o.log, info);
			console.error(`${state}: ${info.origin} ${info.time} root ${info.root}`);
			process.stdout.write(cosign(note, o.name, seed));
			return 0;
		}
		console.error("usage: witness.js verify|watch|keygen (see the header of this file)");
		return 2;
	} catch (error) {
		console.error(error.message);
		return error.conflict ? 3 : 2;
	}
}

if (require.main === module) main(process.argv.slice(2)).then((code) => process.exit(code));
module.exports = { parse, readBody, verify, cosign, remember, keyId, publicRaw };

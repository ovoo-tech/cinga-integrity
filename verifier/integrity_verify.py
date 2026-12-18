#!/usr/bin/env python3
"""Cinga Integrity Format verifier (reference, v0.1) - checks an evidence bundle OFFLINE, with the Python standard library only.

    python3 integrity_verify.py evidence.json [--ots] [--quiet]

What it checks (SPEC.md section 4):
  1. every block: SHA-256 of its Hashed_Text equals its Hash (format 0: the text itself; format 1: b"CINGA-BLOCK-V1\\0" + text),
     indexes run +1, every Previous_Hash equals the previous block's hash, the genesis rule, and the proof rule;
  2. every stamp: the stamped head is the bundle's block at that index -> leaf -> Merkle path -> the stamp's root;
  3. OpenTimestamps: the .ots proof commits to SHA-256 of the root file (header check); with --ots and the `ots` command installed it
     also runs `ots verify` (which asks Bitcoin - nothing here trusts Cinga for that). RFC 3161: the token contains the stamped digest;
     the signature is checked by you: the printed openssl command against the TSA's published CA bundle.

It does NOT show the measurements were true, that a packet came from the device, or legal evidentiary value. Exit code 0 = every
check that could run passed, 1 = a check failed, 2 = the file could not be read. License: MIT."""
import argparse
import base64
import hashlib
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
from decimal import Decimal

V1_PREFIX = b"CINGA-BLOCK-V1\x00"
LEAF_PREFIX, NODE_PREFIX = b"\x00", b"\x01"
OTS_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
LIMIT_TEXT = ("These checks show the records were not altered since the stamped time. They do not show the measurements were true, that a packet "
              "came from the device, or legal evidentiary value.")


# ---------------------------------------------------------------- JCS (RFC 8785), needed for the format-1 proof rule
def _number(value):
	if isinstance(value, bool) or not isinstance(value, (int, float)):
		raise ValueError("not a number")
	if isinstance(value, int):
		return str(value)
	if math.isnan(value) or math.isinf(value):
		raise ValueError("NaN / Infinity")
	if value == 0:
		return "0"
	sign = "-" if value < 0 else ""
	parts = Decimal(repr(abs(value))).as_tuple()
	digits = "".join(str(d) for d in parts.digits)
	exponent = parts.exponent + (len(digits) - len(digits.rstrip("0")))
	digits = digits.rstrip("0") or "0"
	k, n = len(digits), len(digits) + exponent
	if k <= n <= 21:
		return sign + digits + "0" * (n - k)
	if 0 < n <= 21:
		return sign + digits[:n] + "." + digits[n:]
	if -6 < n <= 0:
		return sign + "0." + "0" * (-n) + digits
	e = n - 1
	return sign + (digits if k == 1 else digits[0] + "." + digits[1:]) + ("e+" if e >= 0 else "e-") + str(abs(e))


def jcs(value):
	if value is None:
		return "null"
	if value is True:
		return "true"
	if value is False:
		return "false"
	if isinstance(value, (int, float)):
		return _number(value)
	if isinstance(value, str):
		return json.dumps(value, ensure_ascii=False)
	if isinstance(value, list):
		return "[" + ",".join(jcs(item) for item in value) + "]"
	if isinstance(value, dict):
		return "{" + ",".join(json.dumps(key, ensure_ascii=False) + ":" + jcs(value[key]) for key in sorted(value, key=lambda k: k.encode("utf-16-be"))) + "}"
	raise ValueError("cannot write " + type(value).__name__)


# ---------------------------------------------------------------- the checks
def _sha(data):
	return hashlib.sha256(data).hexdigest()


def block_hash(version, text):
	return _sha(V1_PREFIX + text.encode("utf-8")) if version == 1 else _sha(text.encode("utf-8"))


def proof_ok(version, proof, previous_proof, index, data):
	body = jcs(data) if version == 1 else json.dumps(data, sort_keys=True)
	return _sha(f"{proof ** 2 - previous_proof ** 2 + index}{body}".encode("utf-8")).startswith("0")


def leaf_hash(device_id, index, head_hash):
	return _sha(LEAF_PREFIX + f"{device_id}\x00{index}\x00{head_hash}".encode())


def fold(leaf, path):
	current = leaf
	for step in path:
		pair = bytes.fromhex(step["Hash"]) + bytes.fromhex(current) if step["Side"] == "L" else bytes.fromhex(current) + bytes.fromhex(step["Hash"])
		current = _sha(NODE_PREFIX + pair)
	return current


class Report:
	def __init__(self, quiet=False):
		self.lines, self.failed, self.quiet = [], False, quiet

	def ok(self, message):
		self.lines.append(("PASS", message))

	def fail(self, message):
		self.lines.append(("FAIL", message))
		self.failed = True

	def note(self, message):
		self.lines.append(("NOTE", message))

	def show(self):
		for status, message in self.lines:
			if not (self.quiet and status == "PASS"):
				print(f"[{status}] {message}")


def verify_blocks(bundle, report):
	blocks = bundle.get("Blocks") or []
	if not blocks:
		report.fail("The bundle has no blocks.")
		return {}
	hashes, previous, previous_proof = {}, None, None
	for block in blocks:
		index, version, text = block.get("Index"), block.get("Format_Version", 0), block.get("Hashed_Text")
		if version not in (0, 1) or not isinstance(text, str):
			report.fail(f"Block {index}: unknown format version or missing Hashed_Text.")
			return hashes
		computed = block_hash(version, text)
		if computed != block.get("Hash"):
			report.fail(f"Block {index}: SHA-256 of Hashed_Text is {computed[:16]}..., the bundle says {str(block.get('Hash'))[:16]}...")
			return hashes
		try:
			record = json.loads(text)
		except ValueError:
			report.fail(f"Block {index}: Hashed_Text is not JSON.")
			return hashes
		if record.get("Index") != index or record.get("Device_ID") != bundle.get("Device_ID"):
			report.fail(f"Block {index}: the text names another index or device.")
			return hashes
		if previous is None:
			if index == 0 and record.get("Previous_Hash") != "0":
				report.fail("Block 0: the genesis block must have Previous_Hash \"0\".")
				return hashes
		else:
			if index != previous + 1:
				report.fail(f"Index gap: block {previous} is followed by block {index}.")
				return hashes
			if record.get("Previous_Hash") != hashes[previous]:
				report.fail(f"Block {index}: Previous_Hash does not equal the hash of block {previous}.")
				return hashes
			try:
				if not proof_ok(version, record["Proof_Code"], previous_proof, index, record["Block"]):
					report.fail(f"Block {index}: the proof rule fails.")
					return hashes
			except (KeyError, ValueError, TypeError) as error:
				report.fail(f"Block {index}: the proof rule could not be evaluated ({error}).")
				return hashes
		hashes[index], previous, previous_proof = computed, index, record.get("Proof_Code")
	report.ok(f"{len(blocks)} blocks ({blocks[0]['Index']}..{blocks[-1]['Index']}): every hash matches its text, every link and proof holds.")
	return hashes


def ots_commits_to(proof_bytes, root_file):
	"""The .ots header: magic, version 1, the first operation's input digest = SHA-256 of the root file."""
	if not proof_bytes.startswith(OTS_MAGIC):
		return False
	rest = proof_bytes[len(OTS_MAGIC):]
	return len(rest) >= 34 and rest[0] == 1 and rest[1] == 0x08 and rest[2:34] == hashlib.sha256(root_file).digest()


def verify_anchors(bundle, hashes, report, run_ots):
	anchors = bundle.get("Anchors") or []
	if not anchors:
		report.note("The bundle carries no external stamps - the chain links are checked, but nothing ties them to a point in time.")
		return
	device_id = bundle.get("Device_ID")
	for anchor in anchors:
		kind, leaf = anchor.get("Kind"), anchor.get("Leaf") or {}
		label = f"{kind} stamp {anchor.get('Slot') or anchor.get('Day')}"
		head = hashes.get(leaf.get("Head_Index"))
		if head is None:
			report.fail(f"{label}: the stamped head (block {leaf.get('Head_Index')}) is not among the verified blocks.")
			continue
		computed = leaf_hash(device_id, leaf["Head_Index"], head)
		if computed != leaf.get("Leaf_Hash"):
			report.fail(f"{label}: the leaf computed from block {leaf['Head_Index']} differs from the stamped leaf - the block was changed after the stamp.")
			continue
		if fold(computed, anchor.get("Merkle_Path") or []) != anchor.get("Root"):
			report.fail(f"{label}: the Merkle path does not lead to the stamped root.")
			continue
		report.ok(f"{label}: block {leaf['Head_Index']} is in the stamped Merkle root.")
		if kind == "OTS":
			_check_ots(anchor, label, report, run_ots)
		elif kind == "RFC3161":
			_check_rfc3161(anchor, label, report)


def _check_ots(anchor, label, report, run_ots):
	try:
		proof = base64.b64decode(anchor["Proof_Base64"])
		root_file = anchor["Root_File"].encode("ascii")
	except (KeyError, ValueError):
		report.fail(f"{label}: the proof or root file is missing.")
		return
	if root_file.decode() != anchor.get("Root") or not ots_commits_to(proof, root_file):
		report.fail(f"{label}: the .ots proof does not commit to this root file.")
		return
	state = f"Bitcoin height {anchor['Bitcoin_Height']}" if anchor.get("Status") == "CONFIRMED" else "still waiting for Bitcoin (PENDING)"
	report.ok(f"{label}: the .ots proof commits to the root ({state}).")
	if not run_ots:
		report.note(f"{label}: to check it against Bitcoin save Root_File as anchor.txt and Proof_Base64 decoded as anchor.txt.ots, then run: ots verify anchor.txt.ots")
		return
	if shutil.which("ots") is None:
		report.note(f"{label}: --ots was asked but the `ots` command is not installed (pip install opentimestamps-client).")
		return
	with tempfile.TemporaryDirectory() as folder:
		with open(os.path.join(folder, "anchor.txt"), "wb") as handle:
			handle.write(root_file)
		with open(os.path.join(folder, "anchor.txt.ots"), "wb") as handle:
			handle.write(proof)
		result = subprocess.run(["ots", "verify", "anchor.txt.ots"], cwd=folder, capture_output=True, text=True, timeout=120)
	output = (result.stdout + result.stderr).strip().replace("\n", " | ")
	(report.ok if result.returncode == 0 and "Success" in output else report.note)(f"{label}: ots verify -> {output[:300]}")


def _check_rfc3161(anchor, label, report):
	try:
		token = base64.b64decode(anchor["Token_Base64"])
		digest = bytes.fromhex(anchor["Digest_Hex"])
	except (KeyError, ValueError):
		report.fail(f"{label}: the token or digest is missing.")
		return
	if digest not in token:
		report.fail(f"{label}: the timestamp token does not contain the stamped digest.")
		return
	report.ok(f"{label}: the token contains the stamped digest.")
	report.note(f"{label}: the TSA's signature is yours to check: save the token and run  openssl ts -verify -digest {anchor['Digest_Hex']} -in reply.tsr -CAfile <the TSA's CA bundle>.pem")


def verify(bundle, run_ots=False, quiet=False):
	report = Report(quiet)
	if bundle.get("Format") != "cinga-integrity-evidence":
		report.fail("This is not a cinga-integrity-evidence file.")
		return report
	hashes = verify_blocks(bundle, report)
	if not report.failed:
		verify_anchors(bundle, hashes, report, run_ots)
	return report


def main(argv=None):
	parser = argparse.ArgumentParser(description="Verify a Cinga integrity evidence bundle offline.")
	parser.add_argument("bundle")
	parser.add_argument("--ots", action="store_true", help="also run `ots verify` when the ots command is installed")
	parser.add_argument("--quiet", action="store_true", help="print only failures and notes")
	args = parser.parse_args(argv)
	try:
		with open(args.bundle, encoding="utf-8") as handle:
			bundle = json.load(handle)
	except (OSError, ValueError) as error:
		print(f"Cannot read {args.bundle}: {error}", file=sys.stderr)
		return 2
	report = verify(bundle, run_ots=args.ots, quiet=args.quiet)
	report.show()
	print("RESULT:", "FAILED" if report.failed else "every check that could run passed")
	print(LIMIT_TEXT)
	return 1 if report.failed else 0


if __name__ == "__main__":
	sys.exit(main())

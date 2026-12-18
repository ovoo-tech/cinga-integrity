#!/usr/bin/env node
/* node cli.js evidence.json [--quiet]   exit 0 = every check that could run passed, 1 = a check failed, 2 = unreadable */
"use strict";
const fs = require("node:fs");
const { verify } = require("./integrity-verify.js");
const args = process.argv.slice(2), quiet = args.includes("--quiet"), file = args.find((a) => !a.startsWith("--"));
if (!file) { console.error("usage: node cli.js evidence.json [--quiet]"); process.exit(2); }
let bundle;
try { bundle = JSON.parse(fs.readFileSync(file, "utf8")); } catch (e) { console.error(`Cannot read ${file}: ${e.message}`); process.exit(2); }
verify(bundle).then((report) => {
	for (const l of report.lines) if (!(quiet && l.status === "PASS")) console.log(`[${l.status}] ${l.message}`);
	console.log("RESULT:", report.failed ? "FAILED" : "every check that could run passed");
	console.log(require("./integrity-verify.js").LIMIT_TEXT);
	process.exit(report.failed ? 1 : 0);
});

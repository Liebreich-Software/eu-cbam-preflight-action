#!/usr/bin/env node
"use strict";

const { runCbamAudit } = require("./runner.js");

function parseArgs(argv) {
  const args = {
    inputFile: "",
    year: "2026",
    etsPriceEur: "80",
    exposureMode: "phase_in",
    outputDir: "cbam-preflight-audit",
    failOnUnverified: "false",
    failOnErrors: "true",
    workspaceRoot: process.cwd(),
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--help" || a === "-h") args.help = true;
    else if (a === "--input" || a === "-i") args.inputFile = argv[++i] || "";
    else if (a === "--year") args.year = argv[++i] || "2026";
    else if (a === "--ets-price") args.etsPriceEur = argv[++i] || "80";
    else if (a === "--mode") args.exposureMode = argv[++i] || "phase_in";
    else if (a === "--output-dir" || a === "-o") args.outputDir = argv[++i] || "cbam-preflight-audit";
    else if (a === "--fail-on-unverified") args.failOnUnverified = argv[++i] || "true";
    else if (a === "--fail-on-errors") args.failOnErrors = argv[++i] || "true";
    else if (a === "--workspace") args.workspaceRoot = argv[++i] || process.cwd();
    else if (!a.startsWith("-") && !args.inputFile) args.inputFile = a;
  }
  return args;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || !args.inputFile) {
    console.log(
      [
        "eu-cbam-preflight — Zero-Egress EU CBAM Definitive Regime CLI (Reg. (EU) 2023/956 & Omnibus 2025/2083)",
        "",
        "Usage:",
        "  eu-cbam-preflight --input <imports.csv> [--year 2026] [--ets-price 80] [--mode phase_in|gross] [--fail-on-unverified true|false] [--output-dir <dir>]",
        "",
        "Exit codes: 0 = pass, 1 = unverified default-markup gate triggered, 2 = validation / jail error.",
      ].join("\n")
    );
    process.exit(args.help ? 0 : 2);
  }

  const outcome = runCbamAudit({
    inputFile: args.inputFile,
    year: args.year,
    etsPriceEur: args.etsPriceEur,
    exposureMode: args.exposureMode,
    outputDir: args.outputDir,
    failOnUnverified: args.failOnUnverified,
    failOnErrors: args.failOnErrors,
    writeSummary: false,
    workspaceRoot: args.workspaceRoot,
  });

  if (outcome.error) {
    console.error(`ERROR: ${outcome.error}`);
    process.exit(outcome.exitCode || 2);
  }

  process.stdout.write(outcome.markdown);
  process.exit(outcome.exitCode);
}

main();

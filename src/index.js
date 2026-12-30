"use strict";

const { runCbamAudit } = require("./runner.js");

function getInput(name, fallback = "") {
  const k1 = "INPUT_" + name.replace(/ /g, "_").toUpperCase();
  const k2 = "INPUT_" + name.replace(/[- ]/g, "_").toUpperCase();
  if (process.env[k1] !== undefined && process.env[k1] !== "") return process.env[k1].trim();
  if (process.env[k2] !== undefined && process.env[k2] !== "") return process.env[k2].trim();
  return fallback;
}

function main() {
  const outcome = runCbamAudit({
    inputFile: getInput("input-file"),
    year: getInput("reporting-year", "2026"),
    etsPriceEur: getInput("ets-price-eur", "80"),
    exposureMode: getInput("exposure-mode", "phase_in"),
    outputDir: getInput("output-dir", "cbam-preflight-audit"),
    failOnUnverified: getInput("fail-on-unverified", "false"),
    failOnErrors: getInput("fail-on-errors", "true"),
    writeSummary: getInput("write-summary", "true"),
  });

  if (outcome.error) {
    console.error(`::error::${outcome.error}`);
    process.exit(outcome.exitCode || 2);
  }

  const r = outcome.report;
  console.log(
    `EU CBAM Pre-Flight (${r.year}/${r.exposureMode}): triggered=${r.cbamTriggered}, mass=${r.totalMassEligibleTonnes}t, ` +
      `missing_verified=${r.missingVerifiedLines}, exposure=EUR ${r.totalCurrentExposureEur.toFixed(2)}, ` +
      `remaining_savings=EUR ${r.remainingPenaltySavingsEur.toFixed(2)}`
  );
  if (outcome.exitCode === 2) {
    console.error(`::error::EU CBAM validation failed: ${r.validationErrors} line(s) have invalid CN codes or quantities.`);
    process.exit(2);
  }
  if (outcome.exitCode === 1) {
    console.error(
      `::error::EU CBAM unverified default-value markup gate triggered: ${r.missingVerifiedLines} active line(s) lack verified supplier SEE ` +
        `(remaining savings potential: EUR ${r.remainingPenaltySavingsEur.toFixed(2)}).`
    );
    process.exit(1);
  }
}

main();

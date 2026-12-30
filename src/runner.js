"use strict";

const fs = require("node:fs");
const path = require("node:path");
const engine = require("./cbam-engine.js");

function parseBool(val, defaultValue) {
  if (val === undefined || val === null || String(val).trim() === "") return defaultValue;
  const s = String(val).trim().toLowerCase();
  if (["true", "1", "yes", "on"].includes(s)) return true;
  if (["false", "0", "no", "off"].includes(s)) return false;
  return defaultValue;
}

function resolveInsideJail(targetPath, jailRoot, mustExist) {
  if (!targetPath || typeof targetPath !== "string") {
    throw new Error("Path must be a non-empty string.");
  }
  const realJail = fs.realpathSync(path.resolve(jailRoot));
  const candidate = path.isAbsolute(targetPath)
    ? path.resolve(targetPath)
    : path.resolve(realJail, targetPath);

  if (mustExist) {
    if (!fs.existsSync(candidate)) {
      throw new Error(`Input file not found: ${targetPath}`);
    }
    const realTarget = fs.realpathSync(candidate);
    const rel = path.relative(realJail, realTarget);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
      throw new Error(`Workspace jail violation: '${targetPath}' resolves outside workspace root.`);
    }
    return realTarget;
  }

  // For output paths that may not exist yet, resolve nearest existing ancestor via realpathSync
  let probe = candidate;
  const tail = [];
  while (!fs.existsSync(probe)) {
    const parent = path.dirname(probe);
    if (parent === probe) break;
    tail.unshift(path.basename(probe));
    probe = parent;
  }
  const realBase = fs.realpathSync(probe);
  const fullNormalized = path.resolve(realBase, ...tail);
  const rel = path.relative(realJail, fullNormalized);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`Workspace jail violation: output path '${targetPath}' escapes workspace root.`);
  }
  return fullNormalized;
}

function fmtEur(v) {
  const [whole, dec] = Number(v || 0).toFixed(2).split(".");
  return `€${whole.replace(/\B(?=(\d{3})+(?!\d))/g, ",")}.${dec}`;
}

function escMd(s) {
  return String(s === undefined || s === null ? "" : s)
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ");
}

function buildMarkdownSummary(report) {
  const lines = [];
  lines.push("## EU CBAM Definitive Regime Pre-Flight Audit (`Reg. (EU) 2023/956` · Omnibus `2025/2083`)");
  lines.push("");
  if (report.validationErrors > 0) {
    lines.push(`> **Validation Errors Detected:** ${report.validationErrors} import line(s) have invalid CN codes or quantities.`);
  } else if (!report.cbamTriggered) {
    lines.push(`> **Exempt (< 50t Omnibus Threshold):** Cumulative Annex I mass is **${report.totalMassEligibleTonnes} t** (< 50.0 t) with 0 Hydrogen/Electricity lines.`);
  } else if (report.missingVerifiedLines > 0) {
    lines.push(
      `> **Punitive Default-Value Markup Risk (${report.year}):** **${report.missingVerifiedLines}** active CBAM line(s) lack verified supplier SEE — estimated remaining savings from collecting verified actuals: **${fmtEur(report.remainingPenaltySavingsEur)}**.`
    );
  } else {
    lines.push(`> **Verified Actuals Complete:** All active CBAM lines carry verified supplier SEE (already avoiding **${fmtEur(report.avoidedByActualsEur)}** vs default-value markups).`);
  }
  lines.push("");
  lines.push("| Metric | Value |");
  lines.push("|---|---:|");
  lines.push(`| Reporting Year / Mode | ${report.year} · \`${report.exposureMode}\` (phase-in ${(report.phaseInFactor * 100).toFixed(1)}%) |`);
  lines.push(`| Assumed EU ETS Price | ${fmtEur(report.etsPriceEur)} / tCO2e |`);
  lines.push(`| Cumulative Annex I Mass-Eligible Tonnes | ${report.totalMassEligibleTonnes} t (50t threshold: ${report.massThresholdExceeded ? "EXCEEDED" : "exempt"}) |`);
  lines.push(`| Zero-Threshold Sectors (H2 / Electricity) | ${report.hasZeroThresholdSector ? "ACTIVE" : "None"} |`);
  lines.push(`| CBAM Obligation Triggered | **${report.cbamTriggered ? "YES" : "NO"}** |`);
  lines.push(`| Active Lines Missing Verified Supplier SEE | **${report.missingVerifiedLines}** |`);
  lines.push(`| Current Estimated Certificate Exposure | **${fmtEur(report.totalCurrentExposureEur)}** |`);
  lines.push(`| Counterfactual Default-Only Exposure | ${fmtEur(report.totalDefaultOnlyExposureEur)} |`);
  lines.push(`| Already Avoided by Verified Actuals | ${fmtEur(report.avoidedByActualsEur)} |`);
  lines.push(`| Remaining Verified-SEE Savings Potential | **${fmtEur(report.remainingPenaltySavingsEur)}** |`);
  lines.push("");
  lines.push("### Import Line Breakdown");
  lines.push("| # | CN Code | Sector | Origin | Qty | Status | Markup | Eff. SEE | Current Cost | Savings Potential |");
  lines.push("|---:|---|---|---|---:|---|---:|---:|---:|---:|");
  for (const ln of report.lines) {
    const unit = ln.sector ? ln.sector.unit : "t";
    lines.push(
      `| ${ln.index} | \`${escMd(ln.cnFormatted)}\` | ${escMd(ln.sector ? ln.sector.labelEn : "—")} | ${escMd(ln.origin)} | ${ln.quantity} ${unit} | \`${ln.status}\` | +${ln.markupPct}% | ${ln.effectiveSee} | ${fmtEur(ln.currentCostEur)} | ${fmtEur(ln.savingsPotentialEur)} |`
    );
  }
  lines.push("");
  lines.push("_100% local zero-egress execution · Technical calculation aid, not customs/legal/tax advice (§ 2 RDG). Interactive zero-egress CBAM workbook & verified-supplier pack: [liebreichsoftware.com/tools/eu-cbam-certificate-validator/](https://liebreichsoftware.com/tools/eu-cbam-certificate-validator/)_");
  return lines.join("\n") + "\n";
}

function writeGithubOutput(outputFile, kv) {
  if (!outputFile) return;
  const lines = Object.entries(kv).map(([k, v]) => `${k}=${String(v ?? "").replace(/\r?\n/g, " ")}`);
  fs.appendFileSync(outputFile, lines.join("\n") + "\n", "utf8");
}

function runCbamAudit(options) {
  const jailRoot = options.workspaceRoot || process.env.GITHUB_WORKSPACE || process.cwd();
  const outputDirRaw = options.outputDir || "cbam-preflight-audit";
  const year = parseInt(String(options.year || "2026"), 10) || 2026;
  const etsPriceEur = options.etsPriceEur !== undefined && String(options.etsPriceEur) !== "" ? Number(options.etsPriceEur) : 80;
  const exposureMode = String(options.exposureMode || "phase_in").trim() === "gross" ? "gross" : "phase_in";
  const failOnUnverified = parseBool(options.failOnUnverified, false);
  const failOnErrors = parseBool(options.failOnErrors, true);
  const writeSummary = parseBool(options.writeSummary, true);
  const githubOutputPath = options.githubOutputPath || process.env.GITHUB_OUTPUT || "";
  const githubSummaryPath = options.githubSummaryPath || process.env.GITHUB_STEP_SUMMARY || "";

  let rawText = options.rawText;
  let safeOutputDir;
  try {
    if (rawText === undefined) {
      const safeInput = resolveInsideJail(options.inputFile, jailRoot, true);
      rawText = fs.readFileSync(safeInput, "utf8");
    }
    safeOutputDir = resolveInsideJail(outputDirRaw, jailRoot, false);
  } catch (err) {
    return { exitCode: 2, error: err.message };
  }

  let parsedRows;
  try {
    parsedRows = engine.parseCsvRows(rawText);
  } catch (err) {
    return { exitCode: 2, error: `CSV parse failed: ${err.message}` };
  }

  if (!parsedRows.length) {
    return { exitCode: 2, error: "Input CSV contains zero import rows." };
  }

  const report = engine.evaluatePortfolio(parsedRows, { year, etsPriceEur, exposureMode });
  fs.mkdirSync(safeOutputDir, { recursive: true });

  const jsonPath = path.join(safeOutputDir, "cbam-report.json");
  const csvPath = path.join(safeOutputDir, "cbam-report.csv");
  const xmlPath = path.join(safeOutputDir, "cbam-summary.xml");
  const mdPath = path.join(safeOutputDir, "cbam-summary.md");

  const jsonObj = {
    schema: "liebreich-eu-cbam-preflight/v1",
    regulations: ["Reg. (EU) 2023/956", "Omnibus Reg. (EU) 2025/2083", "Implementing Reg. (EU) 2025/2621"],
    zeroEgress: true,
    ...report,
  };
  const csvContent = engine.exportSafeCsv(report);
  const xmlContent = engine.exportCbamXmlSummary(report);
  const mdContent = buildMarkdownSummary(report);

  fs.writeFileSync(jsonPath, JSON.stringify(jsonObj, null, 2) + "\n", "utf8");
  fs.writeFileSync(csvPath, csvContent, "utf8");
  fs.writeFileSync(xmlPath, xmlContent, "utf8");
  fs.writeFileSync(mdPath, mdContent, "utf8");

  const outputs = {
    "cbam-triggered": report.cbamTriggered ? "true" : "false",
    "mass-threshold-exceeded": report.massThresholdExceeded ? "true" : "false",
    "total-mass-tonnes": String(report.totalMassEligibleTonnes),
    "missing-verified-lines": String(report.missingVerifiedLines),
    "validation-errors": String(report.validationErrors),
    "current-exposure-eur": report.totalCurrentExposureEur.toFixed(2),
    "default-only-exposure-eur": report.totalDefaultOnlyExposureEur.toFixed(2),
    "avoided-by-actuals-eur": report.avoidedByActualsEur.toFixed(2),
    "remaining-savings-eur": report.remainingPenaltySavingsEur.toFixed(2),
    "json-report-path": jsonPath,
    "csv-report-path": csvPath,
    "xml-report-path": xmlPath,
  };

  writeGithubOutput(githubOutputPath, outputs);
  if (writeSummary && githubSummaryPath) {
    fs.appendFileSync(githubSummaryPath, mdContent, "utf8");
  }

  let exitCode = 0;
  if (failOnErrors && report.validationErrors > 0) {
    exitCode = 2;
  } else if (failOnUnverified && report.cbamTriggered && report.missingVerifiedLines > 0) {
    exitCode = 1;
  }

  return {
    exitCode,
    report,
    outputs,
    jsonPath,
    csvPath,
    xmlPath,
    mdPath,
    markdown: mdContent,
  };
}

module.exports = {
  parseBool,
  resolveInsideJail,
  buildMarkdownSummary,
  runCbamAudit,
};

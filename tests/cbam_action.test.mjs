import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const engine = require(path.join(ROOT, "src", "cbam-engine.js"));
const { runCbamAudit } = require(path.join(ROOT, "src", "runner.js"));

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test("1. GREEN: Verified industrial imports pass even with failOnUnverified=true", () => {
  const ws = mkTmp("cbam-pass-");
  const csvPath = path.join(ws, "imports.csv");
  fs.copyFileSync(path.join(ROOT, "examples", "verified_industrial_pass.csv"), csvPath);
  const ghOut = path.join(ws, "gh_out.txt");
  const ghSum = path.join(ws, "gh_sum.md");

  const res = runCbamAudit({
    inputFile: "imports.csv",
    workspaceRoot: ws,
    outputDir: "out",
    year: "2026",
    etsPriceEur: "80",
    exposureMode: "phase_in",
    failOnUnverified: "true",
    githubOutputPath: ghOut,
    githubSummaryPath: ghSum,
  });

  assert.equal(res.exitCode, 0);
  assert.equal(res.report.cbamTriggered, true);
  assert.equal(res.report.massThresholdExceeded, true);
  assert.equal(res.report.missingVerifiedLines, 0);
  assert.equal(res.report.validationErrors, 0);
  assert.ok(res.report.avoidedByActualsEur > 0);
  assert.ok(fs.existsSync(res.jsonPath) && fs.existsSync(res.csvPath) && fs.existsSync(res.xmlPath));
  assert.match(fs.readFileSync(ghOut, "utf8"), /missing-verified-lines=0/);
  assert.ok(fs.readFileSync(ghSum, "utf8").includes("Verified Actuals Complete"));
  fs.rmSync(ws, { recursive: true, force: true });
});

test("2. RED -> GREEN: Unverified default-value markup fires exitCode=1 when failOnUnverified=true", () => {
  const ws = mkTmp("cbam-red-");
  fs.copyFileSync(path.join(ROOT, "examples", "unverified_markup_risk.csv"), path.join(ws, "risk.csv"));

  const res = runCbamAudit({
    inputFile: "risk.csv",
    workspaceRoot: ws,
    outputDir: "out",
    year: "2027",
    etsPriceEur: "85",
    exposureMode: "gross",
    failOnUnverified: "true",
  });

  assert.equal(res.exitCode, 1);
  assert.equal(res.report.missingVerifiedLines, 3);
  assert.ok(res.report.remainingPenaltySavingsEur > 0);
  // Check 2027 +20% markup on steel/alu vs statutory flat +1% on fertilisers
  const steel = res.report.lines.find((l) => l.sector && l.sector.id === "iron_steel" && l.origin === "TR");
  const fert = res.report.lines.find((l) => l.sector && l.sector.id === "fertilisers");
  assert.equal(steel.markupPct, 20);
  assert.equal(fert.markupPct, 1);
  fs.rmSync(ws, { recursive: true, force: true });
});

test("3. GREEN: Omnibus 50t SME exemption vs Zero-Threshold Hydrogen (Reg. (EU) 2025/2083)", () => {
  const ws = mkTmp("cbam-50t-");
  // SME under 50t (42.5t TR+UK + 60t DE exempt) -> NOT triggered
  const smeCsv = [
    "cn_code,description,origin,quantity,actual_see,origin_carbon_price_eur",
    "7214 20 00,Steel bars,TR,24.5,,0",
    "7606 11 91,Alu sheets,UK,18.0,,0",
    "7318 16 92,Steel nuts EU,DE,60.0,,0",
  ].join("\n");
  const rSme = runCbamAudit({ rawText: smeCsv, workspaceRoot: ws, outputDir: "sme", failOnUnverified: "true" });
  assert.equal(rSme.exitCode, 0);
  assert.equal(rSme.report.cbamTriggered, false);
  assert.equal(rSme.report.totalCurrentExposureEur, 0);

  // Hydrogen 4.5t (< 50t) -> STILL TRIGGERED!
  fs.copyFileSync(path.join(ROOT, "examples", "hydrogen_zero_threshold.csv"), path.join(ws, "h2.csv"));
  const rH2 = runCbamAudit({ inputFile: "h2.csv", workspaceRoot: ws, outputDir: "h2", failOnUnverified: "true" });
  assert.equal(rH2.exitCode, 1);
  assert.equal(rH2.report.cbamTriggered, true);
  assert.equal(rH2.report.hasZeroThresholdSector, true);
  assert.equal(rH2.report.massThresholdExceeded, false);
  assert.equal(rH2.report.missingVerifiedLines, 1);
  fs.rmSync(ws, { recursive: true, force: true });
});

test("4. RED -> GREEN: CWE-1236 formula injection & XML special chars safely escaped", () => {
  const ws = mkTmp("cbam-cwe-");
  const evilCsv = [
    "cn_code,description,origin,quantity,actual_see,origin_carbon_price_eur",
    "7601 10 00,\"=CMD|' /C calc'!A0 <script>alert(1)</script>\",CN,65,,0",
  ].join("\n");
  const res = runCbamAudit({ rawText: evilCsv, workspaceRoot: ws, outputDir: "out", failOnUnverified: "false" });
  const csvOut = fs.readFileSync(res.csvPath, "utf8");
  const xmlOut = fs.readFileSync(res.xmlPath, "utf8");
  assert.ok(csvOut.includes("'=CMD|' /C calc'!A0"));
  assert.equal(/,=CMD\|/.test(csvOut), false);
  assert.ok(xmlOut.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
  assert.equal(xmlOut.includes("<script>"), false);
  fs.rmSync(ws, { recursive: true, force: true });
});

test("5. RED: Workspace jail (fs.realpathSync) blocks .. traversal and symlink escapes (exitCode=2)", () => {
  const parent = mkTmp("cbam-jail-parent-");
  const ws = path.join(parent, "ws");
  fs.mkdirSync(ws);
  const outsideFile = path.join(parent, "secret.csv");
  fs.writeFileSync(outsideFile, "cn_code,description,origin,quantity\n7208 37 00,Steel,TR,60\n");
  const symlinkPath = path.join(ws, "escape.csv");
  fs.symlinkSync(outsideFile, symlinkPath);

  // Relative traversal
  const r1 = runCbamAudit({ inputFile: "../secret.csv", workspaceRoot: ws, outputDir: "out" });
  assert.equal(r1.exitCode, 2);
  assert.match(r1.error, /Workspace jail violation/);

  // Symlink escape
  const r2 = runCbamAudit({ inputFile: "escape.csv", workspaceRoot: ws, outputDir: "out" });
  assert.equal(r2.exitCode, 2);
  assert.match(r2.error, /Workspace jail violation/);

  // Output dir traversal
  fs.copyFileSync(path.join(ROOT, "examples", "verified_industrial_pass.csv"), path.join(ws, "ok.csv"));
  const r3 = runCbamAudit({ inputFile: "ok.csv", workspaceRoot: ws, outputDir: "../escaped_out" });
  assert.equal(r3.exitCode, 2);
  assert.match(r3.error, /Workspace jail violation/);
  fs.rmSync(parent, { recursive: true, force: true });
});

test("6. RED: Invalid CN code fails closed (exitCode=2)", () => {
  const ws = mkTmp("cbam-badcn-");
  const badCsv = "cn_code,description,origin,quantity\n99,Bad 2-digit CN,BR,10\n";
  const res = runCbamAudit({ rawText: badCsv, workspaceRoot: ws, outputDir: "out", failOnErrors: "true" });
  assert.equal(res.exitCode, 2);
  assert.equal(res.report.validationErrors, 1);
  fs.rmSync(ws, { recursive: true, force: true });
});

test("7. GREEN: CLI end-to-end exit codes (verified=0, unverified gate=1)", () => {
  const ws = mkTmp("cbam-cli-");
  const cli = path.join(ROOT, "src", "cli.js");
  fs.copyFileSync(path.join(ROOT, "examples", "verified_industrial_pass.csv"), path.join(ws, "pass.csv"));
  fs.copyFileSync(path.join(ROOT, "examples", "unverified_markup_risk.csv"), path.join(ws, "risk.csv"));

  const outOk = execFileSync(process.execPath, [
    cli, "--input", "pass.csv", "--workspace", ws, "--output-dir", "out-ok", "--fail-on-unverified", "true",
  ], { encoding: "utf8" });
  assert.ok(outOk.includes("Verified Actuals Complete"));

  let rc = 0;
  try {
    execFileSync(process.execPath, [
      cli, "--input", "risk.csv", "--workspace", ws, "--output-dir", "out-red", "--fail-on-unverified", "true",
    ], { encoding: "utf8", stdio: "pipe" });
  } catch (err) {
    rc = err.status;
  }
  assert.equal(rc, 1);
  fs.rmSync(ws, { recursive: true, force: true });
});

test("8. RED -> GREEN: Zero-egress static audit (0 network APIs in src/)", () => {
  const srcDir = path.join(ROOT, "src");
  for (const f of fs.readdirSync(srcDir)) {
    const code = fs.readFileSync(path.join(srcDir, f), "utf8");
    for (const bad of [/\bfetch\s*\(/, /node:https?/, /require\(["']https?["']\)/, /XMLHttpRequest/, /net\.connect/]) {
      assert.equal(bad.test(code), false, `Forbidden network primitive ${bad} in src/${f}`);
    }
  }
  assert.equal(engine.getDefaultMarkupRate("iron_steel", 2026), 0.1);
  assert.equal(engine.getDefaultMarkupRate("iron_steel", 2027), 0.2);
  assert.equal(engine.getDefaultMarkupRate("iron_steel", 2028), 0.3);
  assert.equal(engine.getDefaultMarkupRate("fertilisers", 2028), 0.01);
});

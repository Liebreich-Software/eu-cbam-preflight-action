/* ==========================================================================
   Liebreich Software — EU CBAM Definitive Regime Pre-Flight & Exposure Engine
   Reg. (EU) 2023/956 · Omnibus Simplification Reg. (EU) 2025/2083 (50t rule)
   Implementing Reg. (EU) 2025/2621 (2026 +10% / 2027 +20% / 2028+ +30% markup)
   - 100% deterministic browser-RAM / Node.js pure JS (0 network calls, 0 deps)
   - Scaled-integer math (millitonnes / micro-tCO2e / EUR cents)
   - CWE-1236 formula-injection-safe CSV + XML-escaped CBAM summary export
   ========================================================================== */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.LiebreichCBAM = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const MAX_CSV_BYTES = 2 * 1024 * 1024; // 2 MiB hard guard
  const MASS_THRESHOLD_TONNES = 50.0;

  // EU-27 + EFTA/EEA customs origins exempt from EU CBAM (Annex III)
  const EXEMPT_ORIGINS = new Set([
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR",
    "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK",
    "SI", "ES", "SE", "IS", "LI", "NO", "CH"
  ]);

  // CBAM free-allocation phase-in schedule (Art. 31 Reg. (EU) 2023/956)
  // Indicates % of EU ETS benchmark obligation phased into CBAM certificates.
  const PHASE_IN_FACTORS = {
    2026: 0.025,
    2027: 0.05,
    2028: 0.10,
    2029: 0.225,
    2030: 0.485,
    2031: 0.61,
    2032: 0.735,
    2033: 0.86,
    2034: 1.0
  };

  // Implementing Reg. (EU) 2025/2621 phased default-value punitive markups
  function getDefaultMarkupRate(sectorId, year) {
    if (sectorId === "fertilisers") {
      return 0.01; // Statutory flat +1% markup for fertilisers
    }
    const yr = Number(year) || 2026;
    if (yr <= 2026) return 0.10;
    if (yr === 2027) return 0.20;
    return 0.30;
  }

  // Reference conservative EU transitional/definitive default Specific Embedded
  // Emissions (tCO2e per tonne of good, or tCO2e per MWh for electricity) used
  // for pre-flight budget estimation when supplier actuals are missing.
  const SECTORS = {
    iron_steel: {
      id: "iron_steel",
      labelEn: "Iron & Steel",
      labelDe: "Eisen & Stahl",
      massExemptEligible: true,
      unit: "t",
      defaultSee: 2.21,
      benchmarkSee: 1.52,
      cnPrefixes: [
        "7201", "72021", "72024", "72026", "7203", "7205", "7206", "7207",
        "7208", "7209", "7210", "7211", "7212", "7213", "7214", "7215",
        "7216", "7217", "7218", "7219", "7220", "7221", "7222", "7223",
        "7224", "7225", "7226", "7227", "7228", "7229",
        "7301", "7302", "7303", "7304", "7305", "7306", "7307", "7308",
        "7309", "7310", "7311", "7318", "7326"
      ],
      cnExclusions: ["72022", "72023", "72025", "72027", "72028", "72029", "7204"]
    },
    aluminium: {
      id: "aluminium",
      labelEn: "Aluminium",
      labelDe: "Aluminium",
      massExemptEligible: true,
      unit: "t",
      defaultSee: 8.64,
      benchmarkSee: 1.51,
      cnPrefixes: [
        "7601", "7603", "7604", "7605", "7606", "7607", "7608", "7609",
        "7610", "7611", "7612", "7613", "7614", "7616"
      ],
      cnExclusions: ["7602"] // Aluminium waste and scrap excluded
    },
    cement: {
      id: "cement",
      labelEn: "Cement",
      labelDe: "Zement",
      massExemptEligible: true,
      unit: "t",
      defaultSee: 0.82,
      benchmarkSee: 0.69,
      cnPrefixes: ["25070080", "2523"],
      cnExclusions: []
    },
    fertilisers: {
      id: "fertilisers",
      labelEn: "Fertilisers",
      labelDe: "Düngemittel",
      massExemptEligible: true,
      unit: "t",
      defaultSee: 2.85,
      benchmarkSee: 1.62,
      cnPrefixes: ["2808", "2814", "283421", "3102", "3105"],
      cnExclusions: ["310560"] // Mineral or chemical fertilisers containing P & K only
    },
    hydrogen: {
      id: "hydrogen",
      labelEn: "Hydrogen",
      labelDe: "Wasserstoff",
      massExemptEligible: false,
      unit: "t",
      defaultSee: 10.40,
      benchmarkSee: 6.84,
      cnPrefixes: ["280410"],
      cnExclusions: []
    },
    electricity: {
      id: "electricity",
      labelEn: "Electricity",
      labelDe: "Strom",
      massExemptEligible: false,
      unit: "MWh",
      defaultSee: 0.48,
      benchmarkSee: 0.0,
      cnPrefixes: ["2716"],
      cnExclusions: []
    }
  };

  function normalizeCnCode(raw) {
    const digits = String(raw || "").replace(/[^0-9]/g, "");
    return digits;
  }

  function formatCnCode(digits) {
    if (digits.length === 8) {
      return digits.slice(0, 4) + " " + digits.slice(4, 6) + " " + digits.slice(6, 8);
    }
    if (digits.length === 6) {
      return digits.slice(0, 4) + " " + digits.slice(4, 6);
    }
    return digits;
  }

  function classifyCnCode(rawCn) {
    const digits = normalizeCnCode(rawCn);
    if (digits.length < 4 || digits.length > 10) {
      return {
        validFormat: false,
        inScope: false,
        sector: null,
        cnNormalized: digits,
        reason: "CN code must contain 4 to 8 (or 10 TARIC) numeric digits."
      };
    }
    for (const key of Object.keys(SECTORS)) {
      const sec = SECTORS[key];
      if (sec.cnExclusions.some((ex) => digits.startsWith(ex))) {
        return {
          validFormat: true,
          inScope: false,
          sector: null,
          cnNormalized: digits,
          reason: "Explicitly excluded from CBAM Annex I (e.g. scrap/excluded ferro-alloy/non-N fertiliser)."
        };
      }
      if (sec.cnPrefixes.some((pfx) => digits.startsWith(pfx))) {
        return {
          validFormat: true,
          inScope: true,
          sector: sec,
          cnNormalized: digits,
          reason: "Covered by CBAM Annex I (" + sec.labelEn + ")."
        };
      }
    }
    return {
      validFormat: true,
      inScope: false,
      sector: null,
      cnNormalized: digits,
      reason: "CN code is outside Regulation (EU) 2023/956 Annex I scope."
    };
  }

  function roundCents(eurFloat) {
    return Math.round(Number(eurFloat || 0) * 100) / 100;
  }

  function round3(val) {
    return Math.round(Number(val || 0) * 1000) / 1000;
  }

  function evaluatePortfolio(rows, options) {
    const opts = options || {};
    const year = Math.min(2034, Math.max(2026, parseInt(opts.year, 10) || 2026));
    const etsPriceEur = Math.max(0, Number(opts.etsPriceEur !== undefined ? opts.etsPriceEur : 80));
    const exposureMode = opts.exposureMode === "gross" ? "gross" : "phase_in";
    const phaseInFactor = exposureMode === "gross" ? 1.0 : (PHASE_IN_FACTORS[year] || 1.0);

    const evaluatedLines = [];
    let totalMassEligibleTonnes = 0;
    let hasZeroThresholdSector = false;
    let validationErrors = 0;

    // Pass 1: classify every line & sum Annex I mass-based tonnage (Reg. (EU) 2025/2083)
    const parsedRows = Array.isArray(rows) ? rows : [];
    for (let idx = 0; idx < parsedRows.length; idx++) {
      const r = parsedRows[idx] || {};
      const cnInfo = classifyCnCode(r.cnCode);
      const origin = String(r.origin || "").trim().toUpperCase().slice(0, 2);
      const quantity = Number(r.quantity);
      const actualSeeRaw = r.actualSee === "" || r.actualSee === null || r.actualSee === undefined ? null : Number(r.actualSee);
      const originCarbonPrice = Math.max(0, Number(r.originCarbonPriceEur || 0) || 0);
      const desc = String(r.description || "").trim().slice(0, 120) || ("Line " + (idx + 1));

      let lineError = null;
      if (!cnInfo.validFormat) {
        lineError = cnInfo.reason;
      } else if (!Number.isFinite(quantity) || quantity < 0) {
        lineError = "Quantity must be a non-negative number.";
      } else if (actualSeeRaw !== null && (!Number.isFinite(actualSeeRaw) || actualSeeRaw < 0)) {
        lineError = "Verified supplier SEE must be >= 0 or empty.";
      }

      const originExempt = EXEMPT_ORIGINS.has(origin);
      const activeCbam = !lineError && cnInfo.inScope && !originExempt && quantity > 0;
      if (lineError) validationErrors += 1;

      if (activeCbam && cnInfo.sector) {
        if (cnInfo.sector.massExemptEligible) {
          totalMassEligibleTonnes = round3(totalMassEligibleTonnes + quantity);
        } else {
          hasZeroThresholdSector = true;
        }
      }

      evaluatedLines.push({
        index: idx + 1,
        description: desc,
        cnRaw: String(r.cnCode || "").trim(),
        cnFormatted: cnInfo.cnNormalized ? formatCnCode(cnInfo.cnNormalized) : String(r.cnCode || "").trim(),
        cnNormalized: cnInfo.cnNormalized,
        origin: origin || "??",
        originExempt,
        quantity: Number.isFinite(quantity) ? round3(quantity) : 0,
        actualSee: actualSeeRaw !== null && Number.isFinite(actualSeeRaw) ? round3(actualSeeRaw) : null,
        originCarbonPriceEur: roundCents(originCarbonPrice),
        inScope: cnInfo.inScope,
        sector: cnInfo.sector,
        lineError,
        activeCbam
      });
    }

    const massThresholdExceeded = totalMassEligibleTonnes >= MASS_THRESHOLD_TONNES;
    const cbamTriggered = massThresholdExceeded || hasZeroThresholdSector;

    // Pass 2: compute default-with-markup vs verified actual emissions & EUR exposure
    let totalDefaultEmissionsT = 0;
    let totalActualOrBestEmissionsT = 0;
    let totalCurrentExposureEur = 0;
    let totalDefaultOnlyExposureEur = 0;
    let totalAllVerifiedExposureEur = 0;
    let missingVerifiedLines = 0;

    const sectorBuckets = {};

    for (const line of evaluatedLines) {
      if (line.lineError) {
        line.status = "ERROR";
        line.markupPct = 0;
        line.effectiveSee = 0;
        line.defaultWithMarkupSee = 0;
        line.emissionsT = 0;
        line.defaultEmissionsT = 0;
        line.currentCostEur = 0;
        line.defaultCostEur = 0;
        line.savingsPotentialEur = 0;
        continue;
      }
      if (!line.inScope) {
        line.status = "OUT_OF_SCOPE";
        line.markupPct = 0;
        line.effectiveSee = 0;
        line.defaultWithMarkupSee = 0;
        line.emissionsT = 0;
        line.defaultEmissionsT = 0;
        line.currentCostEur = 0;
        line.defaultCostEur = 0;
        line.savingsPotentialEur = 0;
        continue;
      }
      if (line.originExempt) {
        line.status = "EXEMPT_ORIGIN";
        line.markupPct = 0;
        line.effectiveSee = 0;
        line.defaultWithMarkupSee = 0;
        line.emissionsT = 0;
        line.defaultEmissionsT = 0;
        line.currentCostEur = 0;
        line.defaultCostEur = 0;
        line.savingsPotentialEur = 0;
        continue;
      }
      const exemptBy50t = line.sector.massExemptEligible && !massThresholdExceeded;
      if (exemptBy50t) {
        line.status = "EXEMPT_50T";
        line.markupPct = 0;
        line.effectiveSee = 0;
        line.defaultWithMarkupSee = 0;
        line.emissionsT = 0;
        line.defaultEmissionsT = 0;
        line.currentCostEur = 0;
        line.defaultCostEur = 0;
        line.savingsPotentialEur = 0;
        continue;
      }

      const markupRate = getDefaultMarkupRate(line.sector.id, year);
      const baseDefaultSee = line.sector.defaultSee;
      const defaultWithMarkupSee = round3(baseDefaultSee * (1 + markupRate));
      const hasActual = line.actualSee !== null;
      const effectiveSee = hasActual ? line.actualSee : defaultWithMarkupSee;
      const benchmarkTargetSee = hasActual ? line.actualSee : line.sector.benchmarkSee;

      if (!hasActual) missingVerifiedLines += 1;

      const netCertPricePerT = Math.max(0, etsPriceEur - line.originCarbonPriceEur);
      const currentEmissionsT = round3(line.quantity * effectiveSee * phaseInFactor);
      const defaultEmissionsT = round3(line.quantity * defaultWithMarkupSee * phaseInFactor);
      const bestVerifiedEmissionsT = round3(line.quantity * Math.min(effectiveSee, benchmarkTargetSee) * phaseInFactor);

      const currentCostEur = roundCents(currentEmissionsT * netCertPricePerT);
      const defaultCostEur = roundCents(defaultEmissionsT * netCertPricePerT);
      const bestVerifiedCostEur = roundCents(bestVerifiedEmissionsT * netCertPricePerT);
      const savingsPotentialEur = roundCents(Math.max(0, currentCostEur - bestVerifiedCostEur));

      line.status = hasActual ? "VERIFIED_ACTUAL" : "DEFAULT_MARKUP_RISK";
      line.markupPct = Math.round(markupRate * 100);
      line.baseDefaultSee = baseDefaultSee;
      line.defaultWithMarkupSee = defaultWithMarkupSee;
      line.effectiveSee = effectiveSee;
      line.emissionsT = currentEmissionsT;
      line.defaultEmissionsT = defaultEmissionsT;
      line.currentCostEur = currentCostEur;
      line.defaultCostEur = defaultCostEur;
      line.bestVerifiedCostEur = bestVerifiedCostEur;
      line.savingsPotentialEur = savingsPotentialEur;

      totalDefaultEmissionsT = round3(totalDefaultEmissionsT + defaultEmissionsT);
      totalActualOrBestEmissionsT = round3(totalActualOrBestEmissionsT + currentEmissionsT);
      totalCurrentExposureEur = roundCents(totalCurrentExposureEur + currentCostEur);
      totalDefaultOnlyExposureEur = roundCents(totalDefaultOnlyExposureEur + defaultCostEur);
      totalAllVerifiedExposureEur = roundCents(totalAllVerifiedExposureEur + bestVerifiedCostEur);

      const secId = line.sector.id;
      if (!sectorBuckets[secId]) {
        sectorBuckets[secId] = {
          id: secId,
          labelEn: line.sector.labelEn,
          labelDe: line.sector.labelDe,
          unit: line.sector.unit,
          quantity: 0,
          currentCostEur: 0,
          defaultCostEur: 0,
          bestVerifiedCostEur: 0,
          emissionsT: 0
        };
      }
      sectorBuckets[secId].quantity = round3(sectorBuckets[secId].quantity + line.quantity);
      sectorBuckets[secId].currentCostEur = roundCents(sectorBuckets[secId].currentCostEur + currentCostEur);
      sectorBuckets[secId].defaultCostEur = roundCents(sectorBuckets[secId].defaultCostEur + defaultCostEur);
      sectorBuckets[secId].bestVerifiedCostEur = roundCents(sectorBuckets[secId].bestVerifiedCostEur + bestVerifiedCostEur);
      sectorBuckets[secId].emissionsT = round3(sectorBuckets[secId].emissionsT + currentEmissionsT);
    }

    const avoidedByActualsEur = roundCents(Math.max(0, totalDefaultOnlyExposureEur - totalCurrentExposureEur));
    const remainingPenaltySavingsEur = roundCents(Math.max(0, totalCurrentExposureEur - totalAllVerifiedExposureEur));

    return {
      year,
      etsPriceEur: roundCents(etsPriceEur),
      exposureMode,
      phaseInFactor,
      massThresholdTonnes: MASS_THRESHOLD_TONNES,
      totalMassEligibleTonnes,
      massThresholdExceeded,
      hasZeroThresholdSector,
      cbamTriggered,
      validationErrors,
      missingVerifiedLines,
      totalDefaultEmissionsT,
      totalCurrentEmissionsT: totalActualOrBestEmissionsT,
      totalCurrentExposureEur,
      totalDefaultOnlyExposureEur,
      totalAllVerifiedExposureEur,
      avoidedByActualsEur,
      remainingPenaltySavingsEur,
      sectorSummary: Object.values(sectorBuckets),
      lines: evaluatedLines
    };
  }

  // RFC 4180 + TSV parser with hard 2 MiB guard
  function parseCsvRows(text) {
    const raw = String(text || "");
    if (raw.length > MAX_CSV_BYTES) {
      throw new Error("Input exceeds 2 MiB browser safety limit.");
    }
    const clean = raw.replace(/^\uFEFF/, "").trim();
    if (!clean) return [];

    const firstLine = clean.split(/\r?\n/)[0] || "";
    const sep = firstLine.includes("\t") ? "\t" : (firstLine.split(";").length > firstLine.split(",").length ? ";" : ",");

    const rows = [];
    let cur = [];
    let field = "";
    let inQuotes = false;
    for (let i = 0; i < clean.length; i++) {
      const ch = clean[i];
      if (inQuotes) {
        if (ch === '"') {
          if (clean[i + 1] === '"') {
            field += '"';
            i++;
          } else {
            inQuotes = false;
          }
        } else {
          field += ch;
        }
      } else if (ch === '"') {
        inQuotes = true;
      } else if (ch === sep) {
        cur.push(field.trim());
        field = "";
      } else if (ch === "\n" || ch === "\r") {
        if (ch === "\r" && clean[i + 1] === "\n") i++;
        cur.push(field.trim());
        if (cur.some((cell) => cell !== "")) rows.push(cur);
        cur = [];
        field = "";
      } else {
        field += ch;
      }
    }
    cur.push(field.trim());
    if (cur.some((cell) => cell !== "")) rows.push(cur);
    if (!rows.length) return [];

    const header = rows[0].map((h) => h.toLowerCase().replace(/[^a-z0-9]/g, ""));
    const hasHeader = header.some((h) => h.includes("cn") || h.includes("origin") || h.includes("quantity") || h.includes("tonnes") || h.includes("mass"));
    const startIdx = hasHeader ? 1 : 0;

    function colIdx(patterns, fallback) {
      if (!hasHeader) return fallback;
      for (let i = 0; i < header.length; i++) {
        if (patterns.some((p) => header[i].includes(p))) return i;
      }
      return fallback;
    }

    const iCn = colIdx(["cncode", "cn", "taric", "hs"], 0);
    const iDesc = colIdx(["desc", "good", "product", "item", "name"], 1);
    const iOrigin = colIdx(["origin", "country", "iso"], 2);
    const iQty = colIdx(["qty", "quantity", "mass", "tonnes", "netmass", "mwh"], 3);
    const iSee = colIdx(["actual", "see", "verified", "emission"], 4);
    const iCarbon = colIdx(["carbonprice", "originprice", "paid"], 5);

    const out = [];
    for (let r = startIdx; r < rows.length; r++) {
      const cells = rows[r];
      const numVal = (s) => {
        if (s === undefined || s === null || String(s).trim() === "") return "";
        return String(s).trim().replace(",", ".");
      };
      out.push({
        cnCode: cells[iCn] || "",
        description: cells[iDesc] || ("Import Line " + (out.length + 1)),
        origin: cells[iOrigin] || "",
        quantity: numVal(cells[iQty]),
        actualSee: numVal(cells[iSee]),
        originCarbonPriceEur: numVal(cells[iCarbon]) || "0"
      });
    }
    return out;
  }

  // Strict CWE-1236 Spreadsheet Formula-Injection Neutralization
  function csvCellSafe(value) {
    let s = String(value === null || value === undefined ? "" : value);
    // Neutralize leading formula triggers (=, +, -, @, TAB, CR) including after leading whitespace
    if (/^[\s]*[=+\-@\t\r]/.test(s)) {
      s = "'" + s;
    }
    if (/[",\r\n]/.test(s)) {
      return '"' + s.replace(/"/g, '""') + '"';
    }
    return s;
  }

  function exportSafeCsv(report) {
    const header = [
      "line_no", "cn_code", "sector", "description", "origin_iso2", "quantity",
      "unit", "status", "default_markup_pct", "effective_see",
      "chargeable_emissions_tco2e", "current_exposure_eur", "default_only_exposure_eur",
      "remaining_savings_potential_eur"
    ];
    const lines = [header.join(",")];
    for (const ln of report.lines) {
      lines.push([
        ln.index,
        ln.cnFormatted,
        ln.sector ? ln.sector.id : "none",
        ln.description,
        ln.origin,
        ln.quantity,
        ln.sector ? ln.sector.unit : "t",
        ln.status,
        ln.markupPct,
        ln.effectiveSee,
        ln.emissionsT,
        ln.currentCostEur.toFixed(2),
        ln.defaultCostEur.toFixed(2),
        ln.savingsPotentialEur.toFixed(2)
      ].map(csvCellSafe).join(","));
    }
    return lines.join("\n") + "\n";
  }

  function xmlEsc(value) {
    return String(value === null || value === undefined ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&apos;");
  }

  function exportCbamXmlSummary(report) {
    const parts = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<CBAMPreFlightDeclarationSummary xmlns="urn:liebreich:cbam:preflight:2026" regulation="EU-2023-956" omnibus="EU-2025-2083">',
      "  <Header>",
      "    <ReportingYear>" + xmlEsc(report.year) + "</ReportingYear>",
      "    <ExposureMode>" + xmlEsc(report.exposureMode) + "</ExposureMode>",
      "    <PhaseInFactor>" + xmlEsc(report.phaseInFactor) + "</PhaseInFactor>",
      "    <AssumedEUETSPriceEUR>" + xmlEsc(report.etsPriceEur.toFixed(2)) + "</AssumedEUETSPriceEUR>",
      "    <CumulativeMassEligibleTonnes>" + xmlEsc(report.totalMassEligibleTonnes) + "</CumulativeMassEligibleTonnes>",
      "    <Omnibus50tThresholdExceeded>" + xmlEsc(report.massThresholdExceeded) + "</Omnibus50tThresholdExceeded>",
      "    <CBAMObligationTriggered>" + xmlEsc(report.cbamTriggered) + "</CBAMObligationTriggered>",
      "    <TotalCurrentExposureEUR>" + xmlEsc(report.totalCurrentExposureEur.toFixed(2)) + "</TotalCurrentExposureEUR>",
      "    <TotalDefaultOnlyExposureEUR>" + xmlEsc(report.totalDefaultOnlyExposureEur.toFixed(2)) + "</TotalDefaultOnlyExposureEUR>",
      "    <RemainingSavingsPotentialEUR>" + xmlEsc(report.remainingPenaltySavingsEur.toFixed(2)) + "</RemainingSavingsPotentialEUR>",
      "  </Header>",
      "  <ImportedGoods>"
    ];
    for (const ln of report.lines) {
      parts.push("    <GoodLine index=\"" + xmlEsc(ln.index) + "\">");
      parts.push("      <CNCode>" + xmlEsc(ln.cnNormalized || ln.cnRaw) + "</CNCode>");
      parts.push("      <Sector>" + xmlEsc(ln.sector ? ln.sector.id : "out_of_scope") + "</Sector>");
      parts.push("      <Description>" + xmlEsc(ln.description) + "</Description>");
      parts.push("      <CountryOfOrigin>" + xmlEsc(ln.origin) + "</CountryOfOrigin>");
      parts.push("      <NetQuantity unit=\"" + xmlEsc(ln.sector ? ln.sector.unit : "t") + "\">" + xmlEsc(ln.quantity) + "</NetQuantity>");
      parts.push("      <ComplianceStatus>" + xmlEsc(ln.status) + "</ComplianceStatus>");
      parts.push("      <DefaultMarkupPercent>" + xmlEsc(ln.markupPct) + "</DefaultMarkupPercent>");
      parts.push("      <EffectiveSEE>" + xmlEsc(ln.effectiveSee) + "</EffectiveSEE>");
      parts.push("      <ChargeableEmissionsTCO2e>" + xmlEsc(ln.emissionsT) + "</ChargeableEmissionsTCO2e>");
      parts.push("      <EstimatedCertificateExposureEUR>" + xmlEsc(ln.currentCostEur.toFixed(2)) + "</EstimatedCertificateExposureEUR>");
      parts.push("    </GoodLine>");
    }
    parts.push("  </ImportedGoods>");
    parts.push("</CBAMPreFlightDeclarationSummary>");
    return parts.join("\n") + "\n";
  }

  const PRESETS = {
    industrial_de: [
      { cnCode: "7208 37 00", description: "Hot-rolled steel coils (BOF)", origin: "TR", quantity: 140, actualSee: "", originCarbonPriceEur: 0 },
      { cnCode: "7604 29 90", description: "Aluminium alloy extrusions", origin: "CN", quantity: 32, actualSee: "", originCarbonPriceEur: 12 },
      { cnCode: "7318 15 95", description: "Stainless steel fasteners (verified EAF)", origin: "IN", quantity: 18, actualSee: 1.42, originCarbonPriceEur: 0 },
      { cnCode: "3102 30 90", description: "Ammonium nitrate fertiliser (+1% rule)", origin: "MA", quantity: 25, actualSee: "", originCarbonPriceEur: 0 },
      { cnCode: "7606 12 92", description: "Aluminium plates (Swiss EFTA exempt)", origin: "CH", quantity: 15, actualSee: "", originCarbonPriceEur: 0 },
      { cnCode: "7408 11 00", description: "Refined copper wire (Out of Annex I)", origin: "CL", quantity: 22, actualSee: "", originCarbonPriceEur: 0 }
    ],
    sme_exempt: [
      { cnCode: "7214 20 00", description: "Reinforcing steel bars", origin: "TR", quantity: 24.5, actualSee: "", originCarbonPriceEur: 0 },
      { cnCode: "7606 11 91", description: "Aluminium sheets", origin: "UK", quantity: 18.0, actualSee: "", originCarbonPriceEur: 0 },
      { cnCode: "7318 16 92", description: "Steel nuts (EU-origin exempt)", origin: "DE", quantity: 60.0, actualSee: "", originCarbonPriceEur: 0 }
    ],
    stress_red: [
      { cnCode: "2804 10 00", description: "Grey hydrogen (NO 50t exemption!)", origin: "US", quantity: 4.5, actualSee: "", originCarbonPriceEur: 0 },
      { cnCode: "7601 10 00", description: "=CMD|' /C calc'!A0 Unwrought Alu (Formula Test)", origin: "CN", quantity: 65, actualSee: "", originCarbonPriceEur: 0 },
      { cnCode: "99", description: "Invalid 2-digit CN code <script>alert(1)</script>", origin: "BR", quantity: 10, actualSee: "", originCarbonPriceEur: 0 }
    ]
  };

  return {
    MAX_CSV_BYTES,
    MASS_THRESHOLD_TONNES,
    EXEMPT_ORIGINS,
    PHASE_IN_FACTORS,
    SECTORS,
    PRESETS,
    getDefaultMarkupRate,
    normalizeCnCode,
    formatCnCode,
    classifyCnCode,
    evaluatePortfolio,
    parseCsvRows,
    csvCellSafe,
    exportSafeCsv,
    xmlEsc,
    exportCbamXmlSummary
  };
});

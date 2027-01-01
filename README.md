# EU CBAM Definitive Regime Pre-Flight Audit — Zero-Egress GitHub Action & CLI

[![CI — EU CBAM Definitive Regime Pre-Flight Action](https://github.com/Liebreich-Software/eu-cbam-preflight-action/actions/workflows/ci.yml/badge.svg)](https://github.com/Liebreich-Software/eu-cbam-preflight-action/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-Install%20Action-238636.svg)](https://github.com/marketplace/actions/eu-cbam-definitive-regime-pre-flight-audit)

> **EU CBAM Definitive Regime (`Reg. (EU) 2023/956`, Omnibus `Reg. (EU) 2025/2083`, Implementing `Reg. (EU) 2025/2621`)**
> Automated customs/BOM CI pre-flight validator quantifying **50-tonne Omnibus mass exemptions**, **zero-threshold Hydrogen & Electricity triggers**, **2026 (`+10%`) / 2027 (`+20%`) / 2028+ (`+30%`)** punitive default-value markups (with statutory flat `+1%` Fertilisers exception), and exact **EUR savings from verified supplier SEE** — **100% local zero-egress Node.js 20**, **zero runtime npm dependencies**, **workspace-jailed (`fs.realpathSync`)**, **CWE-1236 safe CSV**, and **XML-escaped summary**.

- **Interactive Zero-Egress Browser CBAM Calculator (`connect-src 'none'`):** [liebreichsoftware.com/tools/eu-cbam-certificate-validator/](https://liebreichsoftware.com/tools/eu-cbam-certificate-validator/)
- **Self-Serve Commercial CBAM Pre-Flight Packs (`€290` / `€790` / `€1,490` · Final Prices per § 19 UStG):** Instant checkout with offline Ed25519 license & API access on the link above.

---

## Quick Start (GitHub Actions)

```yaml
name: EU CBAM Pre-Flight Gate

on:
  push:
    paths: ["imports/**"]
  workflow_dispatch:

jobs:
  cbam-preflight:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Audit Customs / BOM Imports for CBAM Markup Exposure
        id: cbam
        uses: Liebreich-Software/eu-cbam-preflight-action@v1
        with:
          input-file: examples/unverified_markup_risk.csv
          reporting-year: "2026"       # 2026 (+10%), 2027 (+20%), 2028+ (+30%)
          ets-price-eur: "80"
          exposure-mode: phase_in      # or "gross"
          fail-on-unverified: "true"   # exits 1 if active CBAM lines lack verified supplier SEE

      - name: Upload CBAM Pre-Flight Artifacts
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: cbam-preflight-audit
          path: cbam-preflight-audit/
```

---

## Local CLI Usage (Zero Network, Zero Install)

```bash
# Audit verified industrial BOM (passes exit 0)
node src/cli.js --input examples/verified_industrial_pass.csv --fail-on-unverified true

# Audit unverified BOM in 2027 gross mode (fails RED exit 1 with exact EUR savings table)
node src/cli.js --input examples/unverified_markup_risk.csv --year 2027 --mode gross --fail-on-unverified true
```

---

## Statutory Coverage & Security Guarantees

1. **All 6 Annex I Sectors + Scrap Exclusions:** Iron & Steel (`72xx/73xx`, excluding `7204` scrap & excluded ferro-alloys), Aluminium (`76xx`, excluding `7602` scrap), Cement (`2523`, `25070080`), Fertilisers (`2808/2814/283421/3102/3105`, excluding `310560`), Hydrogen (`280410`), Electricity (`2716`).
2. **Omnibus `50t` Mass Rule (`Reg. (EU) 2025/2083`):** Auto-exempts mass-eligible sectors when cumulative third-country imports are `< 50.0 t`, while strictly enforcing **zero threshold from the 1st unit** on Hydrogen & Electricity.
3. **EU-27 + EFTA Exemptions:** Automatically exempts `EU-27`, `IS`, `LI`, `NO`, `CH`.
4. **Hard Workspace Jail & Injection Safety:** `fs.realpathSync` rejects `..` / symlink escapes outside `$GITHUB_WORKSPACE`; CSV cells neutralize OWASP CWE-1236 formula triggers; XML output strictly escapes `<`, `>`, `&`, `"`, `'`.

---

## Legal Notice

Deterministic technical pre-flight calculation aid — **not** customs brokerage, legal, or tax advice (§ 2 RDG). Licensed under [Apache-2.0](LICENSE).

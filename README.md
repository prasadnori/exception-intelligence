# Exception Intelligence
### AI-Driven False Positive Suppression in Enterprise Vulnerability Management Pipelines

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/)
[![IBM watsonx](https://img.shields.io/badge/IBM-watsonx.ai-052FAD.svg)](https://www.ibm.com/watsonx)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

---

## Overview

Enterprise vulnerability management pipelines generate hundreds of thousands of false positive tickets, consuming analyst time and obscuring genuine security threats. **Exception Intelligence** is a three-layer AI pipeline that suppresses false positives **before** they enter ServiceNow — at the point where Tenable Security Center findings are matched against the CMDB.

This repository accompanies the paper:

> Venkata Nori. *"Exception Intelligence: AI-Driven False Positive Suppression in Enterprise Vulnerability Management Pipelines."* 2026.

---

## The Problem

```
Current Flow (generates noise):
Tenable SC → CMDB Match → CREATE SNOW TICKET (all findings, including FPs)

Exception Intelligence Flow (suppresses noise):
Tenable SC → CMDB Match → AI Score → Suppress FP / CREATE SNOW TICKET (genuine only)
```

In the environment studied:
- ~700,000 open false positive records in ServiceNow
- Top 3 plugins contribute ~100,000 records
- Plugin 80101 (IPMI v2.0) alone: ~33,000 records
- **97.6% auto-dispositionable** via rule engine
- **5 exception decisions** govern ~32,000 records

---

## Architecture — Three Layers

```
┌─────────────────────────────────────────────────────┐
│  Layer 1: Pattern Discovery (K-Means Clustering)     │
│  Automatically discovers exception classes from      │
│  historical vulnerability data — no labels needed    │
└──────────────────────┬──────────────────────────────┘
                       ↓
┌─────────────────────────────────────────────────────┐
│  Layer 2: Rule Engine                                │
│  Deterministic rules derived from discovered         │
│  patterns — RULE-1 through RULE-9 with confidence   │
│  scoring                                             │
└──────────────────────┬──────────────────────────────┘
                       ↓
┌─────────────────────────────────────────────────────┐
│  Layer 3: Generative AI (watsonx Granite)            │
│  Generates audit-quality Close notes for every       │
│  auto-dispositioned record — full audit trail        │
└──────────────────────┬──────────────────────────────┘
                       ↓
┌─────────────────────────────────────────────────────┐
│  ServiceNow API Write-Back                           │
│  State → Closed, Close notes → AI text              │
│  Suppressed findings → Audit log table               │
└─────────────────────────────────────────────────────┘
```

---

## Repository Structure

```
exception-intelligence/
├── simulate_scan_filter_live.py   # Demo: 100 SC findings → AI filter
├── snow_integration.py            # Production: SNOW read/write pipeline
├── data/
│   └── sc_simulated_input.csv    # 100 simulated Security Center findings
├── README.md
└── requirements.txt
```

---

## Scripts

### 1. `simulate_scan_filter_live.py` — Demo Script

Simulates 100 new Tenable Security Center findings passing through the
AI pre-filter. Calls your live watsonx.ai deployed model endpoint.

**What it demonstrates:**
- 30 IPMI BMC findings (Plugin 80101) → all suppressed ✅
- 20 SSL SWEET32 findings → all suppressed ✅
- 10 critical threats (Log4Shell, EternalBlue, BlueKeep...) → all routed to SNOW ✅
- 40 ambiguous medium findings → all routed to SNOW for analyst review ✅

**Run:**
```bash
# Demo mode (no API key needed — uses simulated scoring)
python simulate_scan_filter_live.py

# Live mode (calls real watsonx.ai endpoint)
export WATSONX_API_KEY="your-ibm-cloud-api-key"
python simulate_scan_filter_live.py
```

**Output:**
```
Total SC findings:          100
Suppressed by AI:            50  (50%)
SNOW tickets created:        50  (50%)
Real threats suppressed:      0  ✅ NONE — SAFE!

Projected at 700K findings/cycle:
  Suppressed:     ~350,000 findings
  Hours saved:    ~11,667 analyst hours
```

---

### 2. `snow_integration.py` — Production Script

Full end-to-end pipeline: pulls records from ServiceNow, runs rule
engine, calls watsonx Granite for justification, writes disposition
back to SNOW.

**Run:**
```bash
# Set environment variables
export SNOW_INSTANCE="your-instance.service-now.com"
export SNOW_CLIENT_ID="your-oauth-client-id"
export SNOW_CLIENT_SECRET="your-oauth-client-secret"
export SNOW_USERNAME="your-username"
export SNOW_PASSWORD="your-password"
export WATSONX_API_KEY="your-ibm-cloud-api-key"
export WATSONX_PROJECT_ID="your-project-id"

# Query records only (read-only — safe)
python snow_integration.py --query-only --limit 5

# Dry run (shows what would happen — no SNOW changes)
python snow_integration.py --dry-run --limit 5

# Live run (writes to SNOW)
python snow_integration.py --limit 10
```

---

## Setup

### Prerequisites
- Python 3.8+
- IBM Cloud account with watsonx.ai access
- ServiceNow instance with OAuth2 configured

### Install Dependencies
```bash
pip install -r requirements.txt
```

### Train Your Model (Watson Studio AutoAI)

The model is trained using IBM Watson Studio AutoAI — no local
training script needed:

1. Go to **Watson Studio → New Project → AutoAI Experiment**
2. Upload your labeled vulnerability dataset (CSV)
3. Configure:
   - Prediction type: **Binary Classification**
   - Target column: **is_false_positive**
   - Positive class: **1**
   - Optimized metric: **ROC AUC**
4. Click **Run Experiment**
5. Select best pipeline → **Deploy as Online endpoint**
6. Copy the endpoint URL into `simulate_scan_filter_live.py`

### Training Data Schema

Your training CSV should have these columns:

| Column | Type | Description |
|--------|------|-------------|
| `port` | int | Network port of finding |
| `role` | str | Asset role (bmc, server, hypervisor...) |
| `environment` | str | Production / Development / Staging |
| `assignment_group` | str | Responsible team |
| `risk_score` | float | Vulnerability risk score |
| `vpr_score` | float | Vendor Priority Rating |
| `age_days` | float | Days since finding opened |
| `sla_breached` | int | 1 if past remediation target |
| `severity_num` | int | Severity (0=None to 4=Critical) |
| `epss_score` | float | EPSS exploitation probability |
| `base_score` | float | CVSS base score |
| `exploitability_score` | float | CVSS exploitability |
| `impact_score` | float | CVSS impact |
| `has_pce` | int | 1 if covered by exception plan |
| `is_false_positive` | int | **Label: 1=FP, 0=TP** |

### Labeling Strategy

Since public labeled datasets for network scanner FPs do not exist,
labels are derived as follows:

```
FP (label=1): State=Exception in SNOW (risk-accepted, non-actionable)
              OR EPSS < 0.01 AND CVSS < 6.0 AND not in CISA KEV

TP (label=0): In CISA Known Exploited Vulnerabilities list
              OR EPSS >= 0.30 AND CVSS >= 7.0
```

Public data sources used for supplemental TP/FP records:
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [Kaggle CVE + EPSS Dataset](https://www.kaggle.com/datasets/francescomanzoni/vulnerability-management-datasets)

---

## Key Results

| Metric | Value |
|--------|-------|
| Dataset size | 33,000 records (Plugin 80101) |
| Auto-disposition rate | **97.6%** |
| Manual review required | 2.4% (237 records) |
| Unique exception decisions governing all records | **5** |
| Analyst hours saved per cycle (one plugin) | **~1,074 hours** |
| Genuine threats suppressed in simulation | **0 (zero)** |
| AutoAI best pipeline | Snap Decision Tree (HPO-1 + FE + HPO-2) |

---

## Simulation Results (100 SC Findings)

| Group | Count | Expected | AI Decision | Correct? |
|-------|-------|----------|-------------|----------|
| IPMI BMC Plugin 80101 | 30 | FP | Suppressed | ✅ |
| SSL SWEET32 Dev Server | 20 | FP | Suppressed | ✅ |
| Log4Shell / EternalBlue / BlueKeep | 10 | TP | SNOW Ticket | ✅ |
| Medium ambiguous findings | 40 | Review | SNOW Ticket | ✅ |

**Zero real threats suppressed.**

---

## The Integration Point

The AI model integrates into the existing Tenable SC → ServiceNow
matching script with **two code changes:**

```python
# BEFORE (creates ticket for every CMDB match)
if cmdb_match:
    create_snow_ticket(finding, cmdb_match)

# AFTER (AI scores first)
if cmdb_match:
    fp_score = get_fp_score(finding, cmdb_match, token)
    if fp_score >= 0.95:
        log_suppression(finding, cmdb_match, fp_score)  # audit trail
    else:
        create_snow_ticket(finding, cmdb_match)
```

All existing CMDB lookup, ticket creation, and SLA logic is unchanged.

---

## Citation

If you use this work, please cite:

```bibtex
@article{nori2026exception,
  title={Exception Intelligence: AI-Driven False Positive Suppression
         in Enterprise Vulnerability Management Pipelines},
  author={Nori, Venkata},
  year={2026}
}
```

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

## Disclaimer

All data used in this research was anonymized prior to publication.
No proprietary, confidential, or personally identifiable information
is included in this repository. Simulated Security Center findings
in `data/sc_simulated_input.csv` are entirely synthetic.

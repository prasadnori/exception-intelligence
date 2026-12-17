# Exception Intelligence

**Research prototype for propagating authorized enterprise risk decisions through vulnerability-management pipelines.**

This repository accompanies the research manuscript:

> Venkata Nori, *Exception Intelligence: Propagating Enterprise Risk Decisions in Vulnerability Management Pipelines* (working revision, 2026).

## Research problem

Enterprise vulnerability scanners can repeatedly report the same finding. Where an organization has an approved, scoped, and current risk-acceptance or compensating-control decision, that decision should be considered before a duplicate remediation ticket is created.

Exception Intelligence studies an integration point between scanner-to-CMDB matching and ServiceNow ticket creation. The aim is to propagate an existing organizational disposition with traceability—not to relabel every accepted risk as a scanner false positive.

### Important terminology

- **Scanner false positive:** the reported vulnerability or condition is not actually present.
- **Risk-accepted finding:** the vulnerability exists, but an authorized decision accepts the residual risk for a defined scope and period.
- **Mitigated finding:** the vulnerability exists and compensating controls reduce risk.
- **Actionable finding:** investigation or remediation remains necessary.

Risk acceptance, mitigation, and non-remediability are not synonymous with scanner false positives.

## Research status and evidence boundaries

This repository contains a research prototype and a supplementary public-data pilot. It is **not a validated production security control**.

The public-data pilot combines:
- NVD CVE records published in the stated 2025 Q1 window;
- CISA Known Exploited Vulnerabilities (KEV) membership, interpreted with an explicit dateAdded cutoff;
- FIRST EPSS scores, including a separately archived historical snapshot for the exploratory analysis.

**KEV membership is an indicator of inclusion in the catalog, not a complete true-positive label. Absence from KEV does not prove that a vulnerability is unexploited.** Public CVE/KEV/EPSS data do not contain enterprise PCE approvals, CMDB asset roles, compensating-control evidence, or ServiceNow disposition history. Therefore, this pilot cannot validate enterprise exception decisions or the correctness/safety of PCE suppression.

The reported pilot contains 12,412 NVD records for the 2025-01-01 through 2025-03-31 publication window. The analysis excluded 466 records with NVD status Rejected, leaving 11,946 records for descriptive analysis; the historical EPSS join was available for 11,630. The reported KEV comparison identified 43 catalog entries in the cohort using the 2025-03-31 dateAdded cutoff. The comparison used the catalog data available for the study; because a preserved KEV catalog snapshot from that exact date is not included, it should not be described as an exact archived point-in-time catalog.

Exploratory K-Means analysis used four clusters for interpretation, although K=2 had the highest silhouette score among the tested values. The four-cluster solution captured 42 of the 43 KEV-listed records in one cluster (97.67% capture); this is **not** a validated classifier, recall estimate for all exploited vulnerabilities, or evidence of enterprise false-positive suppression. Thirty repeated initializations showed high initialization stability on this same dataset; this does not establish generalization across samples, time periods, organizations, or products.

The revised research direction withdraws earlier unsupported claims of 1.000 AutoAI accuracy, 85–95% production accuracy, and zero genuine threats missed in a synthetic 100-finding simulation. Those values must not be presented as independently validated performance.

## Repository contents

- `research/public_data_acquisition.py` — run-isolated acquisition utility for current public NVD, CISA KEV, and FIRST EPSS feeds. It is not the analysis pipeline used to produce the historical results.
- `research/experiment_results.md` — pilot cohort, descriptive statistics, clustering observations, and limitations.
- `data/manifest.json` — provenance record for the published pilot figures; the acquisition script does not overwrite it.
- `data/summary.csv` — compact summary of the exploratory four-cluster result.
- `simulate_scan_filter_live.py` and `snow_integration.py` — non-operational archival placeholders. The former hosted-model endpoint and enterprise ServiceNow read/write implementation have deliberately been removed from this public branch. These files make no network calls and are not executable demonstrations of the original integration.
- `data/security_center_simulated_input.csv` — illustrative synthetic fixture only. Its expected labels are scenario assumptions, not independently adjudicated ground truth; it cannot support classifier-performance or safety claims. Assignment-group labels have been generalized.

## Acquiring current public data

Python 3.10+ is recommended.

```bash
python -m pip install -r requirements.txt
python research/public_data_acquisition.py
```

The command downloads the current NVD, CISA KEV, and FIRST EPSS feeds and publishes a new run under a unique directory in `data/acquisitions/`. Each run contains its own raw inputs, processed CSV, and manifest. It refuses to overwrite an existing destination, stages files separately, and publishes the completed run only after all steps succeed. It does **not** overwrite the checked-in `data/manifest.json`.

To choose a destination, pass a new, non-existing directory:

```bash
python research/public_data_acquisition.py --output-dir data/acquisitions/my-run
```

**Important:** this acquisition command downloads current source feeds. Its current EPSS scores and current KEV catalog are not the archived historical inputs used for the reported results. The script alone does not reproduce the historical EPSS join, cohort filtering, statistical tests, or clustering tables. The exact historical EPSS snapshot and complete analysis workflow are not currently packaged in this repository; therefore the reported historical results cannot yet be fully reproduced from the repository alone. For the KEV cohort comparison, the report uses a dateAdded cutoff, not a preserved catalog snapshot from 2025-03-31.

NVD rate limits may require an API key or longer request intervals. Review the source terms and cite the original data providers when reusing the data.

## Governance and safety requirements

The original enterprise prototype included RULE-4, which was described as matching a BMC device on port 623 when no PCE was present and then applying a PCE. **That behavior was part of the original implementation; it was not disabled or changed to manual review in the evaluated system.** During this revision, routing such cases to manual review and prohibiting automatic PCE creation were recommended safeguards. They are proposed changes, not implemented or evaluated controls. The public repository no longer contains the operational enterprise integration, so it cannot demonstrate that the recommendation has been deployed.

Any future enterprise implementation should verify, at minimum:
1. an authorized decision exists and applies to the exact asset/finding scope;
2. approval status, owner, rationale, and effective/expiry dates are checked;
3. changes to asset identity, exposure, vulnerability evidence, or compensating controls trigger reassessment;
4. ambiguous or incomplete matches go to human review;
5. suppression is reversible, fully auditable, and does not erase scanner evidence;
6. high-risk and known-exploited findings are not automatically suppressed solely by a statistical score.

These are required safeguards for a responsible design; this repository does not claim that every safeguard is implemented.

## Data and privacy

Only public-source data and synthetic examples should be committed to this public repository. Do not upload enterprise scanner exports, PCE identifiers, internal hostnames/IP addresses, CMDB records, ServiceNow records, credentials, API tokens, or employer-confidential material.

## Citation

A stable archival citation/DOI will be added after a reviewed, versioned release is created. Until then, cite the repository URL and the manuscript version actually consulted:

```text
Nori, V. (2026). Exception Intelligence: Propagating Enterprise Risk
Decisions in Vulnerability Management Pipelines. GitHub repository,
https://github.com/prasadnori/exception-intelligence
```

## License

No license file is currently included in this repository. No open-source license is granted by this repository at this time. Contact the author for permission before redistributing or reusing repository code.

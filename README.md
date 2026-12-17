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
- a CISA Known Exploited Vulnerabilities (KEV) catalog snapshot;
- FIRST EPSS scores, including a historical snapshot for the exploratory analysis.

**KEV membership is an indicator of inclusion in the catalog, not a complete true-positive label. Absence from KEV does not prove that a vulnerability is unexploited.** Public CVE/KEV/EPSS data do not contain enterprise PCE approvals, CMDB asset roles, compensating-control evidence, or ServiceNow disposition history. Therefore, this pilot cannot validate enterprise exception decisions or the correctness/safety of PCE suppression.

The current pilot contains 12,412 NVD records for the 2025-01-01 through 2025-03-31 publication window. The analysis excluded 466 records with NVD status Rejected, leaving 11,946 records for descriptive analysis; the historical EPSS join was available for 11,630. The point-in-time KEV comparison identified 43 listed records in that analysis cohort. These figures describe this collected pilot only.

Exploratory K-Means analysis used four clusters for interpretation, although K=2 had the highest silhouette score among the tested values. The four-cluster solution captured 42 of the 43 KEV-listed records in one cluster (97.67% capture); this is **not** a validated classifier, recall estimate for all exploited vulnerabilities, or evidence of enterprise false-positive suppression. Thirty repeated initializations showed high initialization stability on this same dataset; this does not establish generalization across samples, time periods, organizations, or products.

The revised research direction withdraws earlier unsupported claims of 1.000 AutoAI accuracy, 85–95% production accuracy, and zero genuine threats missed in a synthetic 100-finding simulation. Those values must not be presented as independently validated performance.

## Repository contents

- `research/public_data_acquisition.py` — reproducible acquisition and integration script for the public-data pilot.
- `research/experiment_results.md` — pilot cohort, descriptive statistics, clustering observations, and limitations.
- `data/manifest.json` — source URLs, collection parameters, row counts, and source-data provenance.
- `data/summary.csv` — compact summary of the exploratory four-cluster result.
- `simulate_scan_filter_live.py` and `snow_integration.py` — non-operational archival placeholders. The former hosted-model endpoint and enterprise ServiceNow read/write implementation have deliberately been removed from this public branch. These files make no network calls and are not executable demonstrations of the original integration.
- `data/security_center_simulated_input.csv` — illustrative synthetic fixture only. Its expected labels are scenario assumptions, not independently adjudicated ground truth; it cannot support classifier-performance or safety claims. Assignment-group labels have been generalized.

## Reproducing the public-data pilot

Python 3.10+ is recommended.

```bash
python -m pip install -r requirements.txt
python research/public_data_acquisition.py
```

The script downloads source data from NVD, CISA, and FIRST EPSS and writes local raw and processed files. NVD rate limits may require an API key or longer request intervals. Review the source terms and cite the original data providers when reusing the data.

## Governance and safety requirements

Any enterprise implementation must verify, at minimum:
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

See the repository license file. Check that any new third-party data or code is compatible with the selected license before redistribution.

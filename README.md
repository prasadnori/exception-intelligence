# Exception Intelligence

**Research prototype for propagating authorized enterprise risk decisions through vulnerability-management pipelines.**

This repository accompanies the working manuscript:

> Venkata Nori, *Exception Intelligence: Propagating Enterprise Risk Decisions in Vulnerability Management Pipelines* (2026 revision).

## Research focus

Enterprise vulnerability scanners can repeatedly report the same finding. When an organization already has an approved, scoped, and current risk disposition, that decision should be considered before a duplicate remediation ticket is created.

Exception Intelligence examines the integration point between scanner-to-CMDB matching and ServiceNow ticket creation. Its central problem is **PCE amplification**: a small number of enterprise risk decisions may govern many repeated scanner findings. The intended contribution is traceable propagation of an existing organizational disposition—not a general-purpose AI classifier and not automatic relabeling of accepted risk as a scanner false positive.

### Distinguish the dispositions

- **Scanner false positive:** the reported vulnerability or condition is not present.
- **Risk-accepted finding:** the vulnerability exists, but an authorized decision accepts residual risk for a defined scope and period.
- **Mitigated finding:** the vulnerability exists and compensating controls reduce risk.
- **Actionable finding:** investigation or remediation remains necessary.

Risk acceptance, mitigation, and non-remediability are not synonymous with scanner false positives.

## Evidence and limitations

The enterprise case study and the public-data pilot are distinct evidence streams. The public-data pilot documented in [research/experiment_results.md](research/experiment_results.md) is **supplementary exploratory analysis**; it is not evidence that enterprise PCE decisions are correct, that ServiceNow suppression is safe, or that the proposed workflow generalizes across organizations.

The repository is a research prototype, **not a validated production security control**. In particular:

- Rule coverage is not verified classification accuracy or false-positive suppression.
- The public CVE/KEV/EPSS pilot has no enterprise PCE approvals, CMDB context, compensating-control evidence, or ServiceNow disposition ground truth.
- Exploratory clustering is not a disposition engine.
- Earlier unsupported claims of 1.000 AutoAI accuracy, 85–95% production accuracy, and zero genuine threats missed in a synthetic 100-finding simulation are withdrawn.
- The repository does not establish enterprise generalizability or validated GenAI factuality.

## Repository contents

- `research/experiment_results.md` — supplementary public-data pilot results and reproducibility limitations; not a validation of the enterprise workflow.
- `research/public_data_acquisition.py` — run-isolated acquisition utility for current public NVD, CISA KEV, and FIRST EPSS feeds.
- `data/manifest.json` and `data/summary.csv` — provenance and compact summary for the exploratory public-data pilot.
- `simulate_scan_filter_live.py` and `snow_integration.py` — non-operational archival placeholders. The operational enterprise integration and hosted-model endpoint have been removed from this public branch; these files make no network calls and are not executable demonstrations of the original integration.
- `data/security_center_simulated_input.csv` — illustrative synthetic fixture only. Its labels are scenario assumptions, not independently adjudicated ground truth.

## Original RULE-4 behavior and proposed safeguard

The original enterprise prototype included RULE-4, which matched a BMC device on port 623 when no PCE was present and then applied a PCE. **That behavior was part of the original implementation; it was not disabled or changed to manual review in the evaluated system.**

During manuscript revision, routing the no-PCE case to manual review and prohibiting automatic PCE creation were recommended safeguards. They are proposed changes, not implemented or evaluated controls. The public repository no longer contains the operational enterprise integration and cannot demonstrate deployment of the recommendation.

Any future implementation should verify that a disposition is authorized, current, and scoped to the exact asset and finding; retain approval, owner, rationale, and expiry evidence; reassess when relevant asset or vulnerability context changes; route ambiguous matches to human review; preserve scanner evidence; and make suppression reversible and auditable. High-risk or known-exploited findings should not be automatically suppressed solely on a statistical score.

## Acquiring current public data

Python 3.10+ is recommended.

```bash
python -m pip install -r requirements.txt
python research/public_data_acquisition.py
```

The command downloads current NVD, CISA KEV, and FIRST EPSS feeds and publishes each run under a unique directory in `data/acquisitions/`. It does not overwrite the checked-in pilot manifest. Current EPSS scores and the current KEV catalog are not the historical inputs used for the reported pilot results. The acquisition script alone does not reproduce the historical EPSS join, cohort filtering, statistical tests, or clustering.

The KEV comparison in the pilot uses a `dateAdded` cutoff from the catalog retrieved for the study, not a preserved catalog snapshot from 2025-03-31. The exact historical EPSS input and complete analysis workflow are not currently packaged here; the historical pilot is therefore not fully reproducible from this repository alone. See [the pilot report](research/experiment_results.md) for details.

## Data and privacy

Commit only public-source data and synthetic examples. Do not upload enterprise scanner exports, PCE identifiers, internal hostnames/IP addresses, CMDB or ServiceNow records, credentials, API tokens, or employer-confidential material.

## Citation

Until a reviewed, versioned archival release is created, cite the repository URL and the manuscript version actually consulted:

```text
Nori, V. (2026). Exception Intelligence: Propagating Enterprise Risk
Decisions in Vulnerability Management Pipelines. GitHub repository,
https://github.com/prasadnori/exception-intelligence
```

## License

No license file is currently included. No open-source license is granted by this repository at this time. Contact the author for permission before redistributing or reusing repository code.

> **Scope note:** This file documents a supplementary exploratory public-data pilot. It is not part of the core enterprise case-study evidence in the concise manuscript revision and must not be used to validate PCE decisions, false-positive classification, ServiceNow suppression safety, or cross-enterprise generalizability. The pilot findings and their reproducibility limitations are retained here for transparency.

# Public-data pilot: exploratory results

## Cohort and provenance

- NVD publication window: 2025-01-01 through 2025-03-31.
- NVD records collected: 12,412 unique CVEs.
- CISA KEV catalog available at collection: 1,850 entries.
- KEV comparison basis: catalog entries with `dateAdded` on or before 2025-03-31, drawn from the catalog retrieved for this study. This is not a preserved KEV catalog snapshot from 2025-03-31; later catalog edits or removals may affect exact historical membership.
- Current EPSS file at collection: 428,382 entries.
- NVD Rejected status records excluded from analytical cohort: 466.
- Analytical cohort: 11,946 records.
- Historical EPSS snapshot: score date 2025-03-31, model version v2025.03.14.
- Records with historical EPSS joined: 11,630.
- KEV matches under the dateAdded cutoff in the analytical cohort: 43.

The cohort is defined by NVD publication timestamp, not by CVE identifier year. Current EPSS values are not substituted for historical scores in the point-in-time comparison. The KEV comparison uses the dateAdded field from the catalog available at collection; it is an as-of-date approximation, not an archived catalog snapshot.

## Descriptive comparison

| Measure | KEV-listed (n=43) | Not listed under dateAdded cutoff (n=11,587) |
|---|---:|---:|
| Mean CVSS | 8.214 | 6.597 |
| Median CVSS | 8.2 | 6.5 |
| Mean historical EPSS | 0.407501 | 0.003599 |
| Median historical EPSS | 0.34327 | 0.00039 |

The Mann–Whitney U statistic was 494,844.5 (p = 2.4492e-29). The normalized U statistic (U divided by 43 × 11,587) was approximately 0.9932. Interpreted as a probability-of-superiority measure, this is the probability that a randomly selected KEV-listed record has a higher historical EPSS score than a randomly selected non-listed record **plus half the probability of a tie**. It is not the strict probability of a higher score alone. The reported CVSS–EPSS association should be recomputed and its correlation type explicitly named in the final manuscript before citation.

These results show separation between KEV catalog membership groups in this cohort. KEV non-membership is not evidence that a CVE is unexploited.

## Exploratory K-Means

Silhouette scores for k=2 through k=10 were: 0.4428, 0.4124, 0.3997, 0.3873, 0.3961, 0.3874, 0.3831, 0.3895, and 0.3927. Thus k=2 had the highest silhouette score. A four-cluster solution was retained only for exploratory interpretation because it isolated a high-EPSS group; it was not selected as the silhouette optimum.

| Cluster | n | Mean CVSS | Median CVSS | Mean historical EPSS | Median historical EPSS | KEV count | KEV within cluster |
|---|---:|---:|---:|---:|---:|---:|---:|
| 0 | 4,944 | 7.034 | 7.10 | 0.00039 | 0.00037 | 0 | 0.000% |
| 1 | 430 | 7.750 | 7.75 | 0.12345 | 0.02539 | 42 | 9.767% |
| 2 | 2,050 | 8.777 | 8.80 | 0.00130 | 0.00088 | 1 | 0.049% |
| 3 | 4,206 | 4.920 | 5.30 | 0.00037 | 0.00030 | 0 | 0.000% |

The high-EPSS cluster contained 42 of 43 KEV-listed records (97.67% capture). This is a descriptive capture statistic for catalog membership in this cohort, **not** a validated classifier recall or general measure of exploit detection.

Thirty repeated K-Means initializations yielded mean adjusted Rand index 0.9994 (SD 0.0004; min 0.9991; max 1.0000) against the baseline clustering. This assesses initialization stability on the same dataset only; it does not establish sampling, temporal, organizational, or external validity.

## Interpretation and limits

1. CVSS and EPSS provide different signals in this cohort; the cluster with the highest mean CVSS was not the high-EPSS cluster.
2. K-Means is exploratory grouping, not a disposition engine and not a substitute for deterministic approval checks.
3. This public data cannot establish whether an enterprise PCE is approved, current, correctly scoped, or supported by effective compensating controls.
4. The pilot does not validate ServiceNow ticket suppression, false-positive identification, enterprise generalization, or threat-safety.
5. No production accuracy, zero-missed-threat, or enterprise PCE suppression performance claim is supported by these results.

## Enterprise implementation caveat

The original enterprise RULE-4 behavior was not disabled or changed to manual review in the evaluated implementation. The recommendation to route the no-PCE case to manual review and prohibit automatic PCE creation is a proposed safety correction made during this revision; it was not an implemented or evaluated control. Accordingly, the paper must not imply that the original system enforced this safeguard. The operational integration has been removed from this public repository, so the repository cannot demonstrate deployment of the proposed correction.

## Reproducibility note

The repository's acquisition utility downloads current source snapshots into a unique run directory and does not overwrite the checked-in pilot manifest. It uses current EPSS scores, so it cannot reproduce the historical EPSS scores used for the figures above. The exact archived EPSS input and complete analysis code for cohort filtering, statistical testing, and clustering are not currently packaged in this repository. Accordingly, the reported historical results are **not fully reproducible from the repository alone** at this time. Preserve the archived EPSS file, source files, timestamps, API parameters, and checksums with any future reproducibility release.

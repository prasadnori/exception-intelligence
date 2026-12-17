# Public-data pilot: exploratory results

## Cohort and provenance

- NVD publication window: 2025-01-01 through 2025-03-31.
- NVD records collected: 12,412 unique CVEs.
- CISA KEV catalog at collection: 1,850 entries.
- Current EPSS file at collection: 428,382 entries.
- NVD Rejected status records excluded from analytical cohort: 466.
- Analytical cohort: 11,946 records.
- Historical EPSS snapshot: score date 2025-03-31, model version v2025.03.14.
- Records with historical EPSS joined: 11,630.
- Historical KEV matches in the analytical cohort: 43.

The cohort is defined by NVD publication timestamp, not by CVE identifier year. Current EPSS values are not substituted for historical scores in the point-in-time comparison.

## Descriptive comparison

| Measure | KEV-listed (n=43) | Not listed in historical KEV (n=11,587) |
|---|---:|---:|
| Mean CVSS | 8.214 | 6.597 |
| Median CVSS | 8.2 | 6.5 |
| Mean historical EPSS | 0.407501 | 0.003599 |
| Median historical EPSS | 0.34327 | 0.00039 |

The Mann–Whitney U statistic was 494,844.5 (p = 2.4492e-29). The probability that a randomly selected KEV-listed record had a higher historical EPSS score than a randomly selected non-listed record was approximately 0.9932. The reported CVSS–EPSS association should be recomputed and its correlation type explicitly named in the final manuscript before citation.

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

## Reproducibility note

The acquisition script downloads current source snapshots. For a historical prediction study, obtain and preserve the relevant historical EPSS snapshot for each prediction date. Keep source files, timestamps, API parameters, and checksums. The exact archived EPSS snapshot used for the figures above was collected separately; the acquisition script's current EPSS download alone will not reproduce those historical scores.

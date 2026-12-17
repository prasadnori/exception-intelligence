"""Acquire and integrate a run-isolated public-source Exception Intelligence pilot.

This utility downloads current public feeds. It does not reproduce the archived
historical EPSS analysis and does not infer false positives or enterprise
risk-acceptance decisions. Each run is staged independently and published only
after every download, parse, output, and checksum operation succeeds.

Run: python research/public_data_acquisition.py
Optional: --output-dir data/acquisitions/my-run
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import time
import uuid

import pandas as pd
import requests

START = "2025-01-01T00:00:00.000"
END = "2025-03-31T23:59:59.999"
KEV_DATE_CUTOFF = "2025-03-31"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
HEADERS = {"User-Agent": "Exception-Intelligence-Research/1.0"}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def get(url: str, **kwargs):
    response = requests.get(url, headers=HEADERS, timeout=120, **kwargs)
    response.raise_for_status()
    return response


def fetch_nvd(raw_dir: Path) -> pd.DataFrame:
    rows, start = [], 0
    while True:
        params = {
            "pubStartDate": START,
            "pubEndDate": END,
            "startIndex": start,
            "resultsPerPage": 2000,
        }
        payload = get(NVD, params=params).json()
        page = payload.get("vulnerabilities", [])
        rows.extend(page)
        total = int(payload.get("totalResults", 0))
        start += len(page)
        print(f"NVD: {min(start, total)} / {total}")
        if start >= total or not page:
            break
        time.sleep(6)

    (raw_dir / "nvd_cves_pilot.json").write_text(
        json.dumps(rows, ensure_ascii=False), encoding="utf-8"
    )
    records = []
    for item in rows:
        cve = item.get("cve", {})
        description = next(
            (d.get("value", "") for d in cve.get("descriptions", [])
             if d.get("lang") == "en"),
            "",
        )
        metrics = cve.get("metrics", {})
        score = severity = version = vector = None
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                metric = metrics[key][0]
                cvss = metric.get("cvssData", {})
                score = cvss.get("baseScore")
                severity = cvss.get("baseSeverity") or metric.get("baseSeverity")
                version = cvss.get("version")
                vector = cvss.get("vectorString")
                break
        cwes = sorted({
            detail.get("value")
            for weakness in cve.get("weaknesses", [])
            for detail in weakness.get("description", [])
            if detail.get("value", "").startswith("CWE-")
        })
        records.append({
            "cve_id": cve.get("id"),
            "published": cve.get("published"),
            "last_modified": cve.get("lastModified"),
            "vuln_status": cve.get("vulnStatus"),
            "description": description,
            "cvss_base_score": score,
            "cvss_severity": severity,
            "cvss_version": version,
            "cvss_vector": vector,
            "cwe_ids": "|".join(cwes),
        })
    return pd.DataFrame(records)


def acquire(output_dir: Path) -> None:
    # All mutable files are written beneath this unique staging directory.
    raw_dir = output_dir / "raw"
    processed_dir = output_dir / "processed"
    raw_dir.mkdir(parents=True)
    processed_dir.mkdir(parents=True)

    kev_payload = get(KEV).json()
    (raw_dir / "cisa_kev_catalog.json").write_text(
        json.dumps(kev_payload, indent=2), encoding="utf-8"
    )
    kev = pd.DataFrame(kev_payload.get("vulnerabilities", []))
    if not {"cveID", "dateAdded"}.issubset(kev.columns):
        raise RuntimeError("CISA KEV response is missing cveID or dateAdded")
    kev = kev.rename(columns={"cveID": "cve_id"})
    kev["cve_id"] = kev["cve_id"].astype(str).str.upper()
    kev["dateAdded"] = pd.to_datetime(kev["dateAdded"], errors="coerce")
    # Use the catalog's dateAdded field to avoid counting vulnerabilities added
    # after the NVD cohort end date. This is not an archived 2025 KEV snapshot.
    kev_asof = kev.loc[kev["dateAdded"].dt.date.astype("string") <= KEV_DATE_CUTOFF].copy()

    nvd = fetch_nvd(raw_dir)
    epss_path = raw_dir / "epss_scores_current.csv.gz"
    epss_path.write_bytes(get(EPSS).content)
    epss = pd.read_csv(epss_path, compression="gzip", comment="#")
    epss.columns = [column.strip().lower() for column in epss.columns]
    epss = epss.rename(columns={"cve": "cve_id"})
    epss["cve_id"] = epss["cve_id"].astype(str).str.upper()
    epss["epss"] = pd.to_numeric(epss["epss"], errors="coerce")
    epss["percentile"] = pd.to_numeric(epss["percentile"], errors="coerce")

    kev_columns = [
        column for column in [
            "cve_id", "vendorProject", "product", "vulnerabilityName",
            "dateAdded", "shortDescription", "requiredAction", "dueDate",
            "knownRansomwareCampaignUse",
        ] if column in kev_asof.columns
    ]
    data = nvd.merge(epss[["cve_id", "epss", "percentile"]], on="cve_id", how="left")
    data = data.merge(
        kev_asof[kev_columns], on="cve_id", how="left", indicator="kev_join"
    )
    data["kev_listed_by_date_added_cutoff"] = data["kev_join"].eq("both").astype("int8")
    data["collection_timestamp_utc"] = datetime.now(timezone.utc).isoformat()
    data["nvd_publication_window_start"] = START
    data["nvd_publication_window_end"] = END
    data["kev_date_added_cutoff"] = KEV_DATE_CUTOFF
    data["label_semantics"] = (
        "CISA KEV membership with dateAdded on/before 2025-03-31; "
        "not complete exploited/not-exploited ground truth"
    )

    csv_path = processed_dir / "exception_intelligence_public_pilot.csv"
    data.to_csv(csv_path, index=False)
    raw_hashes = {
        str(path.relative_to(output_dir)): sha256(path)
        for path in sorted(raw_dir.rglob("*")) if path.is_file()
    }
    manifest = {
        "project": "Exception Intelligence",
        "collection_timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "output_scope": "This run only; does not overwrite data/manifest.json",
        "nvd_api": NVD,
        "nvd_publication_window_start": START,
        "nvd_publication_window_end": END,
        "cisa_kev_url": KEV,
        "kev_as_of_basis": (
            "Current catalog retrieved at collection; membership filtered to "
            "dateAdded <= 2025-03-31. This is not an archived 2025-03-31 catalog "
            "snapshot and may not reflect later catalog edits or removals."
        ),
        "epss_url": EPSS,
        "epss_temporal_basis": (
            "Current EPSS feed at collection time; not point-in-time scores "
            "for the 2025 cohort."
        ),
        "row_counts": {
            "nvd": len(nvd),
            "kev_current_catalog": len(kev),
            "kev_date_added_on_or_before_cutoff": len(kev_asof),
            "epss_current": len(epss),
            "integrated": len(data),
            "kev_matches_after_date_added_cutoff": int(data["kev_listed_by_date_added_cutoff"].sum()),
        },
        "files_sha256": raw_hashes | {
            str(csv_path.relative_to(output_dir)): sha256(csv_path)
        },
        "label_warning": (
            "KEV membership is not complete exploited/not-exploited ground truth "
            "and is not a scanner false-positive label."
        ),
    }
    (output_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        type=Path,
        help="New destination directory. Must not already exist. "
             "Default: data/acquisitions/<unique-run-id>.",
    )
    args = parser.parse_args()

    if args.output_dir:
        destination = args.output_dir.resolve()
    else:
        run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
        destination = (Path("data/acquisitions") / run_id).resolve()

    if destination.exists():
        raise SystemExit(f"Refusing to overwrite existing output directory: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".exception-intelligence-staging-", dir=destination.parent))
    try:
        acquire(staging)
        # Atomic directory rename publishes this complete run only after success.
        staging.rename(destination)
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise

    print("Published run:", destination)
    print("Run manifest:", destination / "manifest.json")
    print("The checked-in data/manifest.json was not modified.")


if __name__ == "__main__":
    main()

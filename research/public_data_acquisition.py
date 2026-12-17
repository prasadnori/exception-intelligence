"""Acquire and integrate the public-source Exception Intelligence pilot.

This script is a reproducible acquisition utility, not a classifier. It does not
infer scanner false positives or enterprise PCE/risk-acceptance decisions.
Run: python research/public_data_acquisition.py
"""
from __future__ import annotations
from datetime import datetime, timezone
from pathlib import Path
import hashlib, json, time
import requests
import pandas as pd

ROOT = Path("data")
RAW = ROOT / "raw"
PROCESSED = ROOT / "processed"
RAW.mkdir(parents=True, exist_ok=True)
PROCESSED.mkdir(parents=True, exist_ok=True)

START = "2025-01-01T00:00:00.000"
END = "2025-03-31T23:59:59.999"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
HEADERS = {"User-Agent": "Exception-Intelligence-Research/1.0"}

def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def get(url: str, **kwargs):
    response = requests.get(url, headers=HEADERS, timeout=120, **kwargs)
    response.raise_for_status()
    return response

def fetch_nvd() -> pd.DataFrame:
    rows, start = [], 0
    while True:
        params = {"pubStartDate": START, "pubEndDate": END,
                  "startIndex": start, "resultsPerPage": 2000}
        payload = get(NVD, params=params).json()
        rows.extend(payload.get("vulnerabilities", []))
        total = int(payload.get("totalResults", 0))
        start += len(payload.get("vulnerabilities", []))
        print(f"NVD: {min(start, total)} / {total}")
        if start >= total or not payload.get("vulnerabilities"):
            break
        time.sleep(6)
    (RAW / "nvd_cves_pilot.json").write_text(
        json.dumps(rows, ensure_ascii=False), encoding="utf-8")
    records = []
    for item in rows:
        cve = item.get("cve", {})
        desc = next((d.get("value", "") for d in cve.get("descriptions", [])
                     if d.get("lang") == "en"), "")
        metrics = cve.get("metrics", {})
        score = severity = version = vector = None
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                m = metrics[key][0]
                cv = m.get("cvssData", {})
                score, severity = cv.get("baseScore"), cv.get("baseSeverity") or m.get("baseSeverity")
                version, vector = cv.get("version"), cv.get("vectorString")
                break
        cwes = sorted({d.get("value") for w in cve.get("weaknesses", [])
                       for d in w.get("description", []) if d.get("value", "").startswith("CWE-")})
        records.append({
            "cve_id": cve.get("id"), "published": cve.get("published"),
            "last_modified": cve.get("lastModified"),
            "vuln_status": cve.get("vulnStatus"), "description": desc,
            "cvss_base_score": score, "cvss_severity": severity,
            "cvss_version": version, "cvss_vector": vector,
            "cwe_ids": "|".join(cwes)
        })
    return pd.DataFrame(records)

def main():
    kev_json = get(KEV).json()
    (RAW / "cisa_kev_catalog.json").write_text(json.dumps(kev_json, indent=2), encoding="utf-8")
    kev = pd.DataFrame(kev_json.get("vulnerabilities", []))
    if "cveID" not in kev:
        raise RuntimeError("Unexpected CISA KEV response schema")
    kev = kev.rename(columns={"cveID": "cve_id"})
    kev["cve_id"] = kev["cve_id"].astype(str).str.upper()
    nvd = fetch_nvd()
    epss_path = RAW / "epss_scores_current.csv.gz"
    epss_path.write_bytes(get(EPSS).content)
    epss = pd.read_csv(epss_path, compression="gzip", comment="#")
    epss.columns = [c.strip().lower() for c in epss.columns]
    epss = epss.rename(columns={"cve": "cve_id"})
    epss["cve_id"] = epss["cve_id"].astype(str).str.upper()
    epss["epss"] = pd.to_numeric(epss["epss"], errors="coerce")
    epss["percentile"] = pd.to_numeric(epss["percentile"], errors="coerce")
    kev_cols = [c for c in ["cve_id", "vendorProject", "product", "vulnerabilityName",
                            "dateAdded", "shortDescription", "requiredAction", "dueDate",
                            "knownRansomwareCampaignUse"] if c in kev]
    data = nvd.merge(epss[["cve_id", "epss", "percentile"]], on="cve_id", how="left")
    data = data.merge(kev[kev_cols], on="cve_id", how="left", indicator="kev_join")
    data["kev_listed"] = data["kev_join"].eq("both").astype("int8")
    data["collection_timestamp_utc"] = datetime.now(timezone.utc).isoformat()
    data["nvd_publication_window_start"] = START
    data["nvd_publication_window_end"] = END
    data["label_semantics"] = "CISA KEV catalog membership; absence is not proof of non-exploitation"
    out = PROCESSED / "exception_intelligence_public_pilot.csv"
    data.to_csv(out, index=False)
    manifest = {
        "project": "Exception Intelligence",
        "collection_timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "nvd_api": NVD, "nvd_publication_window_start": START,
        "nvd_publication_window_end": END, "cisa_kev_url": KEV, "epss_url": EPSS,
        "row_counts": {"nvd": len(nvd), "kev": len(kev), "epss": len(epss), "integrated": len(data)},
        "files_sha256": {str(p): sha256(p) for p in RAW.rglob("*") if p.is_file()},
        "label_warning": "kev_listed is catalog membership, not complete exploited/not-exploited ground truth; not a false-positive label.",
        "temporal_warning": "Current EPSS scores are not point-in-time scores for the 2025 cohort. Use archived EPSS snapshots for historical prediction experiments."
    }
    (ROOT / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print("Saved", out, "rows:", len(data), "KEV-listed:", int(data["kev_listed"].sum()))

if __name__ == "__main__":
    main()

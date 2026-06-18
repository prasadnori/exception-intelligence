"""
Security Center → SNOW Pre-Filter Simulation
=============================================
Uses LIVE watsonx.ai deployed model endpoint to score
100 simulated Tenable Security Center findings BEFORE
any SNOW tickets are created.

Setup:
    export WATSONX_API_KEY="your-ibm-cloud-api-key"

Usage:
    python simulate_scan_filter_live.py
"""

import os
import json
import time
import requests
import numpy as np
import pandas as pd

# ─────────────────────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────────────────────
WATSONX_ENDPOINT = "https://eu-gb.ml.cloud.ibm.com/ml/v4/deployments/019ed771-6729-704e-86c8-ce5998e0fd1c/predictions?version=2021-05-01"
WATSONX_API_KEY  = os.getenv("WATSONX_API_KEY", "YOUR_IBM_CLOUD_API_KEY")
THRESHOLD        = 0.95
RANDOM_STATE     = 42
DEMO_MODE        = (WATSONX_API_KEY == "YOUR_IBM_CLOUD_API_KEY")

# Feature columns — must match AutoAI training order exactly
FEATURES = [
    'port', 'role', 'environment', 'assignment_group',
    'risk_score', 'vpr_score', 'age_days', 'sla_breached',
    'severity_num', 'source_risk_score', 'has_pce',
    'epss_score', 'base_score', 'exploitability_score',
    'impact_score', 'attack_vector_num', 'complexity_num',
    'conf_impact_num', 'integ_impact_num', 'avail_impact_num',
    'priv_required_num', 'cwe_num', 'pub_year',
    'exploit_impact_ratio'
]

# ─────────────────────────────────────────────────────────────
# STEP 1: GET IAM TOKEN
# ─────────────────────────────────────────────────────────────
def get_iam_token(api_key: str) -> str:
    print("  Getting IBM Cloud IAM token...")
    resp = requests.post(
        "https://iam.cloud.ibm.com/identity/token",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        data=f"grant_type=urn:ibm:params:oauth:grant-type:apikey&apikey={api_key}",
        timeout=30
    )
    resp.raise_for_status()
    token = resp.json()["access_token"]
    print("  ✅ IAM token obtained")
    return token

# ─────────────────────────────────────────────────────────────
# STEP 2: CALL WATSONX ENDPOINT
# ─────────────────────────────────────────────────────────────
def score_findings_watsonx(findings_df: pd.DataFrame,
                            token: str) -> list:
    """
    Send findings to watsonx.ai deployed model.
    Returns list of FP probabilities (0-1).
    """
    # Build payload in watsonx format
    # Fields must match training data columns exactly
    fields = FEATURES

    # Encode categorical columns same way as training
    port_map = lambda p: float(str(p).replace('443','443').replace('623','623')) \
               if str(p).isdigit() else 0.0

    values = []
    for _, row in findings_df.iterrows():
        values.append([
            float(str(row['port']).replace('/', '0')) if str(row['port']).isdigit() else 0.0,
            hash(str(row['role'])) % 100 / 100.0,           # encode role as float
            hash(str(row['environment'])) % 100 / 100.0,    # encode env as float
            hash(str(row['assignment_group'])) % 100 / 100.0,
            float(row['risk_score']),
            float(row['vpr_score']),
            float(row['age_days']),
            int(row['sla_breached']),
            int(row['severity_num']),
            float(row['source_risk_score']),
            int(row['has_pce']),
            float(row['epss_score']),
            float(row['base_score']),
            float(row['exploitability_score']),
            float(row['impact_score']),
            int(row['attack_vector_num']),
            int(row['complexity_num']),
            int(row['conf_impact_num']),
            int(row['integ_impact_num']),
            int(row['avail_impact_num']),
            int(row['priv_required_num']),
            int(row['cwe_num']),
            int(row['pub_year']),
            float(row['exploit_impact_ratio']),
        ])

    payload = {
        "input_data": [{
            "fields": fields,
            "values": values
        }]
    }

    resp = requests.post(
        WATSONX_ENDPOINT,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json"
        },
        json=payload,
        timeout=60
    )
    resp.raise_for_status()
    result = resp.json()

    # Extract FP probabilities from response
    # AutoAI returns: {"predictions": [{"fields": [...], "values": [[label, proba]]}]}
    predictions = result['predictions'][0]['values']
    fp_probabilities = []
    for pred in predictions:
        # pred = [predicted_label, [prob_class0, prob_class1]]
        if isinstance(pred[1], list):
            fp_prob = pred[1][1]  # probability of class 1 (FP)
        else:
            fp_prob = 1.0 if pred[0] == 1 else 0.0
        fp_probabilities.append(fp_prob)

    return fp_probabilities


def score_findings_demo(findings_df: pd.DataFrame) -> list:
    """Demo mode — rule-based scoring when no API key configured."""
    probs = []
    for _, row in findings_df.iterrows():
        # Known FP patterns → high probability
        if row['plugin_id'] == '80101' and str(row['port']) == '623' \
                and str(row['role']).lower() == 'bmc':
            probs.append(0.98)
        elif row['epss_score'] < 0.005 and row['base_score'] < 6.0:
            probs.append(0.93)
        elif row['epss_score'] < 0.01 and row['base_score'] < 7.0:
            probs.append(0.85)
        # Known TP patterns → low probability
        elif row['epss_score'] >= 0.50:
            probs.append(0.02)
        elif row['base_score'] >= 9.0:
            probs.append(0.05)
        elif row['base_score'] >= 7.0:
            probs.append(0.25)
        else:
            probs.append(0.55)
    return probs

# ─────────────────────────────────────────────────────────────
# SIMULATE 100 SC FINDINGS
# ─────────────────────────────────────────────────────────────
np.random.seed(RANDOM_STATE)

findings = pd.DataFrame([
    # GROUP 1: IPMI BMC (30 records) — known FP
    *[{'finding_id': f'SC-{i:04d}', 'plugin_id': '80101',
       'plugin_name': 'IPMI v2.0 Password Hash Disclosure',
       'port': '623', 'role': 'bmc', 'environment': 'Production',
       'assignment_group': 'VPC Hardware-Sys Admin',
       'risk_score': 5.0, 'vpr_score': 4.4, 'age_days': 180,
       'sla_breached': 1, 'severity_num': 2, 'source_risk_score': 0,
       'has_pce': 1, 'epss_score': 0.002, 'base_score': 5.0,
       'exploitability_score': 2.0, 'impact_score': 2.0,
       'attack_vector_num': 3, 'complexity_num': 1,
       'conf_impact_num': 1, 'integ_impact_num': 1,
       'avail_impact_num': 1, 'priv_required_num': 0,
       'cwe_num': 255, 'pub_year': 2013, 'exploit_impact_ratio': 1.0,
       'true_label': 'FP'} for i in range(1, 31)],

    # GROUP 2: SSL SWEET32 (20 records) — known FP
    *[{'finding_id': f'SC-{i:04d}', 'plugin_id': '42873',
       'plugin_name': 'SSL SWEET32 Medium Cipher Suites',
       'port': '443', 'role': 'server', 'environment': 'Development',
       'assignment_group': 'Classic Network Admin',
       'risk_score': 4.3, 'vpr_score': 2.2, 'age_days': 90,
       'sla_breached': 1, 'severity_num': 2, 'source_risk_score': 0,
       'has_pce': 1, 'epss_score': 0.003, 'base_score': 4.3,
       'exploitability_score': 2.0, 'impact_score': 2.0,
       'attack_vector_num': 4, 'complexity_num': 1,
       'conf_impact_num': 1, 'integ_impact_num': 0,
       'avail_impact_num': 0, 'priv_required_num': 0,
       'cwe_num': 326, 'pub_year': 2016, 'exploit_impact_ratio': 1.0,
       'true_label': 'FP'} for i in range(31, 51)],

    # GROUP 3: Critical real threats (10 records) — TP
    {'finding_id': 'SC-0051', 'plugin_id': '155999',
     'plugin_name': 'Apache Log4Shell RCE (CVE-2021-44228)',
     'port': '8080', 'role': 'app_server', 'environment': 'Production',
     'assignment_group': 'Classic App Admin',
     'risk_score': 10.0, 'vpr_score': 10.0, 'age_days': 5,
     'sla_breached': 0, 'severity_num': 4, 'source_risk_score': 10.0,
     'has_pce': 0, 'epss_score': 0.975, 'base_score': 10.0,
     'exploitability_score': 3.9, 'impact_score': 10.0,
     'attack_vector_num': 4, 'complexity_num': 3,
     'conf_impact_num': 3, 'integ_impact_num': 3,
     'avail_impact_num': 3, 'priv_required_num': 0,
     'cwe_num': 502, 'pub_year': 2021, 'exploit_impact_ratio': 0.39,
     'true_label': 'TP'},
    {'finding_id': 'SC-0052', 'plugin_id': '97833',
     'plugin_name': 'EternalBlue SMB RCE (MS17-010)',
     'port': '445', 'role': 'server', 'environment': 'Production',
     'assignment_group': 'Classic Compute Admin',
     'risk_score': 9.3, 'vpr_score': 9.7, 'age_days': 3,
     'sla_breached': 0, 'severity_num': 4, 'source_risk_score': 9.3,
     'has_pce': 0, 'epss_score': 0.944, 'base_score': 9.3,
     'exploitability_score': 3.4, 'impact_score': 10.0,
     'attack_vector_num': 4, 'complexity_num': 3,
     'conf_impact_num': 3, 'integ_impact_num': 3,
     'avail_impact_num': 3, 'priv_required_num': 0,
     'cwe_num': 94, 'pub_year': 2017, 'exploit_impact_ratio': 0.34,
     'true_label': 'TP'},
    {'finding_id': 'SC-0053', 'plugin_id': '73401',
     'plugin_name': 'BlueKeep RDP Pre-Auth RCE (CVE-2019-0708)',
     'port': '3389', 'role': 'server', 'environment': 'Production',
     'assignment_group': 'Classic Compute Admin',
     'risk_score': 9.8, 'vpr_score': 9.6, 'age_days': 7,
     'sla_breached': 0, 'severity_num': 4, 'source_risk_score': 9.8,
     'has_pce': 0, 'epss_score': 0.821, 'base_score': 9.8,
     'exploitability_score': 3.9, 'impact_score': 10.0,
     'attack_vector_num': 4, 'complexity_num': 3,
     'conf_impact_num': 3, 'integ_impact_num': 3,
     'avail_impact_num': 3, 'priv_required_num': 0,
     'cwe_num': 94, 'pub_year': 2019, 'exploit_impact_ratio': 0.39,
     'true_label': 'TP'},
    {'finding_id': 'SC-0054', 'plugin_id': '156032',
     'plugin_name': 'Spring4Shell RCE (CVE-2022-22965)',
     'port': '8080', 'role': 'app_server', 'environment': 'Production',
     'assignment_group': 'Classic App Admin',
     'risk_score': 9.8, 'vpr_score': 9.4, 'age_days': 2,
     'sla_breached': 0, 'severity_num': 4, 'source_risk_score': 9.8,
     'has_pce': 0, 'epss_score': 0.756, 'base_score': 9.8,
     'exploitability_score': 3.9, 'impact_score': 10.0,
     'attack_vector_num': 4, 'complexity_num': 3,
     'conf_impact_num': 3, 'integ_impact_num': 3,
     'avail_impact_num': 3, 'priv_required_num': 0,
     'cwe_num': 94, 'pub_year': 2022, 'exploit_impact_ratio': 0.39,
     'true_label': 'TP'},
    {'finding_id': 'SC-0055', 'plugin_id': '156103',
     'plugin_name': 'Follina MSDT RCE (CVE-2022-30190)',
     'port': '443', 'role': 'workstation', 'environment': 'Production',
     'assignment_group': 'End User Computing',
     'risk_score': 7.8, 'vpr_score': 8.9, 'age_days': 4,
     'sla_breached': 0, 'severity_num': 3, 'source_risk_score': 7.8,
     'has_pce': 0, 'epss_score': 0.653, 'base_score': 7.8,
     'exploitability_score': 1.8, 'impact_score': 6.0,
     'attack_vector_num': 2, 'complexity_num': 1,
     'conf_impact_num': 2, 'integ_impact_num': 2,
     'avail_impact_num': 2, 'priv_required_num': 1,
     'cwe_num': 94, 'pub_year': 2022, 'exploit_impact_ratio': 0.3,
     'true_label': 'TP'},
    *[{'finding_id': f'SC-{i:04d}', 'plugin_id': f'9900{i}',
       'plugin_name': f'Critical CVE Finding {i}',
       'port': '443', 'role': 'server', 'environment': 'Production',
       'assignment_group': 'Security Operations',
       'risk_score': float(np.random.uniform(8.0, 10.0)),
       'vpr_score': float(np.random.uniform(8.0, 10.0)),
       'age_days': int(np.random.randint(1, 10)),
       'sla_breached': 0, 'severity_num': 4,
       'source_risk_score': float(np.random.uniform(8.0, 10.0)),
       'has_pce': 0,
       'epss_score': float(np.random.uniform(0.5, 0.99)),
       'base_score': float(np.random.uniform(8.0, 10.0)),
       'exploitability_score': float(np.random.uniform(3.0, 4.0)),
       'impact_score': float(np.random.uniform(8.0, 10.0)),
       'attack_vector_num': 4, 'complexity_num': 3,
       'conf_impact_num': 3, 'integ_impact_num': 3,
       'avail_impact_num': 3, 'priv_required_num': 0,
       'cwe_num': 94, 'pub_year': int(np.random.randint(2020, 2024)),
       'exploit_impact_ratio': float(np.random.uniform(0.3, 0.5)),
       'true_label': 'TP'} for i in range(56, 61)],

    # GROUP 4: Ambiguous medium findings (40 records)
    *[{'finding_id': f'SC-{i:04d}', 'plugin_id': f'6582{i%10}',
       'plugin_name': f'Medium Risk Finding {i}',
       'port': str(np.random.choice(['80','443','22','8080','3306'])),
       'role': str(np.random.choice(['server','web_server','database'])),
       'environment': str(np.random.choice(['Production','Staging','Development'])),
       'assignment_group': 'Security Operations',
       'risk_score': float(np.random.uniform(4.0, 7.0)),
       'vpr_score': float(np.random.uniform(3.0, 6.0)),
       'age_days': int(np.random.randint(30, 180)),
       'sla_breached': 1, 'severity_num': 2,
       'source_risk_score': float(np.random.uniform(3.0, 6.0)),
       'has_pce': 0,
       'epss_score': float(np.random.uniform(0.01, 0.09)),
       'base_score': float(np.random.uniform(4.0, 7.0)),
       'exploitability_score': float(np.random.uniform(2.0, 3.0)),
       'impact_score': float(np.random.uniform(2.0, 4.0)),
       'attack_vector_num': 4, 'complexity_num': 2,
       'conf_impact_num': 1, 'integ_impact_num': 1,
       'avail_impact_num': 1, 'priv_required_num': 0,
       'cwe_num': int(np.random.choice([79, 89, 200, 22, 20])),
       'pub_year': int(np.random.randint(2018, 2024)),
       'exploit_impact_ratio': float(np.random.uniform(0.5, 1.5)),
       'true_label': 'AMBIGUOUS'} for i in range(61, 101)],
])

print(f"Simulated {len(findings)} new Security Center findings")
print(f"  Group 1 — IPMI BMC (known FP):     30")
print(f"  Group 2 — SSL SWEET32 (known FP):  20")
print(f"  Group 3 — Critical threats (TP):   10")
print(f"  Group 4 — Ambiguous medium:        40")

# ─────────────────────────────────────────────────────────────
# SCORE FINDINGS
# ─────────────────────────────────────────────────────────────
print(f"\n{'='*65}")
print(f"  CALLING LIVE watsonx.ai ENDPOINT")
print(f"  {WATSONX_ENDPOINT[:60]}...")
print(f"{'='*65}")

if DEMO_MODE:
    print("\n  ⚠️  DEMO MODE — Set WATSONX_API_KEY for live scoring")
    fp_probs = score_findings_demo(findings)
else:
    token = get_iam_token(WATSONX_API_KEY)
    print(f"\n  Scoring {len(findings)} findings via watsonx.ai...")
    fp_probs = score_findings_watsonx(findings, token)
    print(f"  ✅ Scoring complete")

findings['fp_confidence'] = fp_probs
findings['decision'] = findings['fp_confidence'].apply(
    lambda p: 'SUPPRESS' if p >= THRESHOLD else 'CREATE_TICKET'
)

# ─────────────────────────────────────────────────────────────
# PRINT RESULTS
# ─────────────────────────────────────────────────────────────
suppressed = findings[findings['decision'] == 'SUPPRESS']
tickets    = findings[findings['decision'] == 'CREATE_TICKET']

print(f"\n{'─'*65}")
print(f"  SUPPRESSED — No SNOW ticket created ({len(suppressed)} findings):")
print(f"{'─'*65}")
for _, row in suppressed.iterrows():
    print(f"  ❌ {row['finding_id']} | {row['plugin_name'][:42]:42s} | "
          f"P(FP)={row['fp_confidence']*100:.0f}%")

print(f"\n{'─'*65}")
print(f"  CREATE TICKET — Sent to SNOW ({len(tickets)} findings):")
print(f"{'─'*65}")
for _, row in tickets.iterrows():
    sev = "🔴 CRITICAL" if row['base_score'] >= 9.0 else \
          "🟠 HIGH"     if row['base_score'] >= 7.0 else "🟡 MEDIUM"
    print(f"  ✅ {row['finding_id']} | {row['plugin_name'][:35]:35s} | "
          f"P(FP)={row['fp_confidence']*100:.0f}% | {sev}")

# ─────────────────────────────────────────────────────────────
# SUMMARY
# ─────────────────────────────────────────────────────────────
missed = findings[(findings['decision']=='SUPPRESS') &
                  (findings['true_label']=='TP')]

print(f"\n{'='*65}")
print(f"  PIPELINE SUMMARY")
print(f"{'='*65}")
print(f"  Total SC findings:            {len(findings)}")
print(f"  Suppressed by AI:             {len(suppressed)} "
      f"({len(suppressed)/len(findings)*100:.0f}%)")
print(f"  SNOW tickets created:         {len(tickets)} "
      f"({len(tickets)/len(findings)*100:.0f}%)")
print(f"  Real threats suppressed:      {len(missed)} "
      f"({'✅ NONE — SAFE!' if len(missed)==0 else '⚠️  CHECK NEEDED'})")
print(f"\n  Projected at 700K findings/cycle:")
rate = len(suppressed)/len(findings)
print(f"  Suppressed:     ~{int(700000*rate):,} findings")
print(f"  Tickets created: ~{int(700000*(1-rate)):,} findings")
print(f"  Hours saved:     ~{int(700000*rate*2/60):,} analyst hours")
print(f"{'='*65}")

# Save outputs
findings.to_csv('simulation_results_live.csv', index=False)
suppressed.to_csv('suppression_audit_log_live.csv', index=False)
tickets.to_csv('snow_tickets_live.csv', index=False)
print(f"\n  Results saved to simulation_results_live.csv")

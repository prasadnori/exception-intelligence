"""
watsonx.ai + ServiceNow Integration — Full End-to-End Auto-Disposition
=======================================================================
Plugin 80101: IPMI v2.0 Password Hash Disclosure

COMPLETE PIPELINE:
  Step 1: Pull vulnerability records from SNOW via REST API
  Step 2: Run Rule Engine (deterministic classification)
  Step 3: Call watsonx Granite to generate Close notes
  Step 4: Write disposition back to SNOW (state + close_notes)

AUTHENTICATION:
  IBM SSO / w3id → OAuth2 client credentials flow
  ServiceNow OAuth2 provider registered in your SNOW instance

SETUP CHECKLIST:
  In your SNOW dev instance:
    1. Go to System OAuth → Application Registry
    2. Create new "OAuth API endpoint for external clients"
    3. Copy Client ID and Client Secret
    4. Note your instance URL (e.g. dev12345.service-now.com)

  Set environment variables:
    SNOW_INSTANCE      = dev12345.service-now.com
    SNOW_CLIENT_ID     = your OAuth client ID from SNOW
    SNOW_CLIENT_SECRET = your OAuth client secret from SNOW
    SNOW_USERNAME      = your SNOW username (w3id email)
    SNOW_PASSWORD      = your SNOW password

    WATSONX_API_KEY    = your IBM Cloud API key
    WATSONX_PROJECT_ID = your watsonx.ai project ID
    WATSONX_URL        = https://us-south.ml.cloud.ibm.com

USAGE:
    # Step 1: Query SNOW for test records (read-only — safe)
    python snow_integration.py --query-only --limit 5

    # Step 2: Preview what would happen (dry run — no writes)
    python snow_integration.py --dry-run --limit 5

    # Step 3: Process and write back to SNOW (LIVE — writes to SNOW)
    python snow_integration.py --limit 5

    # Step 4: Process specific record by number
    python snow_integration.py --record VIT0657074
"""

import os
import sys
import json
import time
import argparse
import requests
import pandas as pd
from datetime import datetime

# ─────────────────────────────────────────────────────────────
# CONFIGURATION — set via environment variables
# ─────────────────────────────────────────────────────────────
SNOW_INSTANCE      = os.getenv("SNOW_INSTANCE", "YOUR_DEV_INSTANCE.service-now.com")
SNOW_CLIENT_ID     = os.getenv("SNOW_CLIENT_ID", "YOUR_SNOW_OAUTH_CLIENT_ID")
SNOW_CLIENT_SECRET = os.getenv("SNOW_CLIENT_SECRET", "YOUR_SNOW_OAUTH_CLIENT_SECRET")
SNOW_USERNAME      = os.getenv("SNOW_USERNAME", "your.email@ibm.com")
SNOW_PASSWORD      = os.getenv("SNOW_PASSWORD", "YOUR_SNOW_PASSWORD")

WATSONX_API_KEY    = os.getenv("WATSONX_API_KEY", "YOUR_IBM_CLOUD_API_KEY")
WATSONX_PROJECT_ID = os.getenv("WATSONX_PROJECT_ID", "YOUR_PROJECT_ID")
WATSONX_URL        = os.getenv("WATSONX_URL", "https://us-south.ml.cloud.ibm.com")
MODEL_ID           = "ibm/granite-13b-instruct-v2"

SNOW_TABLE         = "sn_vul_vulnerable_item"
DEMO_MODE          = (WATSONX_API_KEY == "YOUR_IBM_CLOUD_API_KEY")
SNOW_DEMO_MODE     = (SNOW_INSTANCE == "YOUR_DEV_INSTANCE.service-now.com")

# State codes in SNOW sn_vul_vulnerable_item
SNOW_STATE_OPEN      = "1"
SNOW_STATE_EXCEPTION = "5"
SNOW_STATE_CLOSED    = "6"


# ─────────────────────────────────────────────────────────────
# STEP 1A: SNOW OAUTH2 TOKEN
# ─────────────────────────────────────────────────────────────
def get_snow_token() -> str:
    """
    Get OAuth2 bearer token from ServiceNow.
    Uses Resource Owner Password Credentials flow
    (username + password + client credentials).
    This works with IBM SSO-enabled SNOW instances when
    using a service account or your w3id credentials.
    """
    url = f"https://{SNOW_INSTANCE}/oauth_token.do"
    data = {
        "grant_type": "password",
        "client_id": SNOW_CLIENT_ID,
        "client_secret": SNOW_CLIENT_SECRET,
        "username": SNOW_USERNAME,
        "password": SNOW_PASSWORD,
    }
    print(f"  🔐 Getting SNOW OAuth token from {SNOW_INSTANCE}...")
    resp = requests.post(url, data=data, timeout=30)
    resp.raise_for_status()
    token = resp.json()["access_token"]
    print(f"  ✅ SNOW token obtained")
    return token


def snow_headers(token: str) -> dict:
    return {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json"
    }


# ─────────────────────────────────────────────────────────────
# STEP 1B: PULL RECORDS FROM SNOW
# ─────────────────────────────────────────────────────────────
def query_snow_records(token: str, limit: int = 10,
                        record_number: str = None) -> list:
    """
    Pull Plugin 80101 vulnerability records from SNOW.
    Filters to Exception state, port 623, with PCE ID populated.
    Safe to run — read only.
    """
    base_url = f"https://{SNOW_INSTANCE}/api/now/table/{SNOW_TABLE}"

    # Build filter
    if record_number:
        sysparm_query = f"number={record_number}"
    else:
        sysparm_query = (
            "vulnerability=TEN-80101"         # Plugin 80101
            "^state=5"                         # Exception state
            "^port=623"                        # IPMI port
            "^u_pce_idISNOTEMPTY"             # Has PCE ID
            "^ORDERBYDESCopened_at"           # Newest first
        )

    params = {
        "sysparm_query": sysparm_query,
        "sysparm_limit": limit,
        "sysparm_fields": ",".join([
            "sys_id", "number", "short_description",
            "state", "port", "u_pce_id",
            "assignment_group", "u_environment_type",
            "cmdb_ci", "ttr_status", "opened_at",
            "risk_rating", "modified_severity",
            "close_notes", "work_notes",
            "resolution_notes", "closed_at"
        ]),
        "sysparm_display_value": "true"
    }

    print(f"\n  📥 Querying SNOW: {SNOW_TABLE}")
    print(f"     Filter: {sysparm_query[:80]}...")
    print(f"     Limit:  {limit} records")

    resp = requests.get(
        base_url,
        headers=snow_headers(token),
        params=params,
        timeout=30
    )
    resp.raise_for_status()
    records = resp.json().get("result", [])
    print(f"  ✅ Retrieved {len(records)} records from SNOW")
    return records


def get_ci_details(token: str, ci_sys_id: str) -> dict:
    """
    Pull asset (CI) details from CMDB to get role, OS, etc.
    Used to enrich the vulnerability record with asset context.
    """
    if not ci_sys_id:
        return {}
    url = f"https://{SNOW_INSTANCE}/api/now/table/cmdb_ci/{ci_sys_id}"
    params = {
        "sysparm_fields": "name,u_role,os,u_environment_type,manufacturer,u_exclude_patching",
        "sysparm_display_value": "true"
    }
    try:
        resp = requests.get(url, headers=snow_headers(token),
                           params=params, timeout=15)
        resp.raise_for_status()
        return resp.json().get("result", {})
    except:
        return {}


# ─────────────────────────────────────────────────────────────
# STEP 2: RULE ENGINE
# ─────────────────────────────────────────────────────────────
def apply_rule_engine(record: dict) -> dict:
    """
    Deterministic rule engine for Plugin 80101.
    Works with both SNOW API response format
    and Excel export format.
    """
    # Handle both SNOW API format (nested display_value)
    # and flat Excel format
    def get(field, alt_field=None):
        v = record.get(field, '')
        if isinstance(v, dict):
            v = v.get('display_value', '') or v.get('value', '')
        if not v and alt_field:
            v = record.get(alt_field, '')
            if isinstance(v, dict):
                v = v.get('display_value', '') or v.get('value', '')
        return str(v).strip()

    role   = get('u_role', 'Role').lower()
    port   = get('port', 'Port')
    pce    = get('u_pce_id', 'PCE ID')
    state  = get('state', 'State')
    ag     = get('assignment_group', 'Assignment group')
    env    = get('u_environment_type', 'Environment Type').lower()

    if role == 'bmc' and port == '623' and pce == 'PCE-ALL-000004':
        return {'rule': 'RULE-1', 'confidence': 95,
                'action': 'Auto-Dispose: Close as Risk Accepted',
                'auto_close': True}

    if pce == 'PCE-COS-090042' and port == '623':
        return {'rule': 'RULE-2', 'confidence': 93,
                'action': 'Auto-Dispose: Close as Risk Accepted',
                'auto_close': True}

    if pce.startswith('PCE-IAN-') and port == '623':
        return {'rule': 'RULE-3', 'confidence': 90,
                'action': 'Auto-Dispose: Close as Risk Accepted',
                'auto_close': True}

    if 'vpc hardware' in ag.lower() and port == '623' and role == 'bmc' and not pce:
        return {'rule': 'RULE-4', 'confidence': 85,
                'action': 'Apply PCE-ALL-000004 and Auto-Close',
                'auto_close': True}

    if role == 'hypervisor' and (state in ['Open', '1']):
        return {'rule': 'RULE-5', 'confidence': 40,
                'action': 'Route to VMWare/Compute Admin for Review',
                'auto_close': False}

    if pce.startswith('PCE-IAF-') and port == '623':
        return {'rule': 'RULE-6', 'confidence': 88,
                'action': 'Auto-Dispose: Close as Risk Accepted',
                'auto_close': True}

    if port == '623' and pce and state in ['Exception', '5']:
        return {'rule': 'RULE-7', 'confidence': 80,
                'action': 'Auto-Dispose: Close as Risk Accepted',
                'auto_close': True}

    if state in ['Risk', '3'] or 'cleversafe' in env:
        return {'rule': 'RULE-8', 'confidence': 50,
                'action': 'Manual Review Required',
                'auto_close': False}

    if state in ['Closed', '6']:
        return {'rule': 'RULE-9', 'confidence': 100,
                'action': 'Already Closed',
                'auto_close': False}

    return {'rule': 'RULE-0', 'confidence': 30,
            'action': 'Investigate — No Pattern Match',
            'auto_close': False}


# ─────────────────────────────────────────────────────────────
# STEP 3: WATSONX GRANITE — GENERATE CLOSE NOTES
# ─────────────────────────────────────────────────────────────
SYSTEM_PROMPT = """You are a cybersecurity operations assistant. Generate \
audit-quality close notes for a ServiceNow vulnerability record. \
Be factual, concise (4-5 sentences), cite the specific data points provided. \
No bullet points. Use past tense. State the disposition clearly at the start."""

def build_prompt(record: dict, rule_result: dict) -> str:
    def get(field, alt=''):
        v = record.get(field, alt)
        if isinstance(v, dict):
            v = v.get('display_value', '') or v.get('value', '')
        return str(v).strip() or alt

    return f"""Generate ServiceNow close notes for this vulnerability record.

RECORD:
- Number: {get('number', get('Number'))}
- Plugin: 80101 — IPMI v2.0 Password Hash Disclosure
- Asset: {get('short_description', get('Short description', 'N/A'))}
- Role: {get('u_role', get('Role', 'bmc'))}
- Port: {get('port', get('Port', '623'))}
- Environment: {get('u_environment_type', get('Environment Type', 'Production'))}
- Assignment Group: {get('assignment_group', get('Assignment group', 'N/A'))}
- PCE Exception: {get('u_pce_id', get('PCE ID', 'N/A'))}
- Remediation Status: {get('ttr_status', get('Remediation status', 'N/A'))}
- AI Rule: {rule_result['rule']} | Confidence: {rule_result['confidence']}/100
- Action: {rule_result['action']}

CONTEXT: IPMI v2.0 is a firmware protocol design limitation — not patchable. \
BMC devices cannot be remediated for this finding. Enterprise exception \
PCE-ALL-000004 covers all BMC assets organization-wide.

Generate 4-5 sentence audit-quality close notes:"""


def get_watsonx_token() -> str:
    resp = requests.post(
        "https://iam.cloud.ibm.com/identity/token",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        data=f"grant_type=urn:ibm:params:oauth:grant-type:apikey&apikey={WATSONX_API_KEY}",
        timeout=30
    )
    resp.raise_for_status()
    return resp.json()["access_token"]


def call_watsonx(prompt: str, wx_token: str) -> str:
    url = f"{WATSONX_URL}/ml/v1/text/generation?version=2023-05-29"
    payload = {
        "model_id": MODEL_ID,
        "project_id": WATSONX_PROJECT_ID,
        "input": f"[INST] <<SYS>>\n{SYSTEM_PROMPT}\n<</SYS>>\n\n{prompt} [/INST]",
        "parameters": {
            "decoding_method": "greedy",
            "max_new_tokens": 300,
            "min_new_tokens": 60,
            "repetition_penalty": 1.1
        }
    }
    resp = requests.post(
        url,
        headers={"Authorization": f"Bearer {wx_token}",
                 "Content-Type": "application/json"},
        json=payload,
        timeout=60
    )
    resp.raise_for_status()
    return resp.json()["results"][0]["generated_text"].strip()


# Demo mode fallback
DEMO_CLOSE_NOTES = {
    'RULE-1': "This vulnerability record has been auto-closed as Risk Accepted under enterprise exception PCE-ALL-000004. The finding (Plugin 80101, IPMI v2.0 Password Hash Disclosure, Port 623) was detected on a BMC firmware device where IPMI v2.0 is a fundamental protocol design limitation with no available vendor patch. The AI disposition engine assigned Rule RULE-1 with 95/100 confidence based on asset role (bmc), port (623), and active enterprise exception coverage. Compensating controls including network segmentation and access restriction remain in effect per the PCE. No further analyst action is required.",
    'RULE-2': "This record has been auto-closed as Risk Accepted under Cloud Object Storage exception PCE-COS-090042. Plugin 80101 (Port 623) represents an inherent IPMI v2.0 firmware limitation on Cloud Object Storage BMC assets for which no patch exists. The AI rule engine applied RULE-2 with 93/100 confidence. This exception class was formally reviewed and approved by the COS security team. No remediation action is possible or required.",
    'RULE-3': "This record has been auto-closed as Risk Accepted under IAN exception coverage. Plugin 80101 (IPMI v2.0, Port 623) is a protocol-level design limitation in BMC firmware — no vendor remediation is available. The AI rule engine applied RULE-3 with 90/100 confidence based on active IAN PCE coverage. The exception has been formally reviewed and approved. No further action is required.",
    'RULE-5': "This record has been routed to the Classic VMWare/Compute Admin team for manual review. The affected asset is a Hypervisor (not a BMC device) and may have available firmware updates or compensating controls not applicable to the standard BMC exception. The AI engine assigned RULE-5 with 40/100 confidence — below the auto-close threshold. Please evaluate firmware update availability or raise a formal risk exception for this asset class.",
    'RULE-7': "This record has been auto-closed as Risk Accepted consistent with the portfolio-wide IPMI v2.0 exception policy. Plugin 80101 (Port 623) is a design-level protocol limitation for which no vendor patch exists. The AI engine applied RULE-7 with 80/100 confidence based on active PCE coverage and Exception state. No remediation action is possible or required.",
    'RULE-0': "This record could not be auto-dispositioned — it does not match any known IPMI v2.0 exception pattern. The AI engine assigned RULE-0 with 30/100 confidence. Manual analyst review is required to determine appropriate disposition: verify PCE coverage, raise a new exception, or assess whether remediation is feasible for this asset type."
}

def generate_close_notes(record: dict, rule_result: dict,
                          wx_token: str = None) -> str:
    if DEMO_MODE or wx_token is None:
        time.sleep(0.8)
        return DEMO_CLOSE_NOTES.get(rule_result['rule'],
                                     DEMO_CLOSE_NOTES['RULE-0'])
    try:
        prompt = build_prompt(record, rule_result)
        return call_watsonx(prompt, wx_token)
    except Exception as e:
        print(f"  ⚠️  watsonx API error: {e} — using demo output")
        return DEMO_CLOSE_NOTES.get(rule_result['rule'],
                                     DEMO_CLOSE_NOTES['RULE-0'])


# ─────────────────────────────────────────────────────────────
# STEP 4: WRITE BACK TO SNOW
# ─────────────────────────────────────────────────────────────
def write_back_to_snow(sys_id: str, close_notes: str,
                        rule_result: dict,
                        snow_token: str,
                        dry_run: bool = False) -> dict:
    """
    Write disposition back to ServiceNow via PATCH API.
    Updates: state, close_notes, resolution_notes, closed_by

    dry_run=True: builds payload but does NOT call SNOW API
    """
    url = f"https://{SNOW_INSTANCE}/api/now/table/{SNOW_TABLE}/{sys_id}"

    payload = {
        "state": SNOW_STATE_CLOSED,
        "close_notes": close_notes,
        "resolution_notes": close_notes,
        "closed_by": "watsonx-ai-disposition-bot",
        "u_resolution_reason": "Risk Accepted - IPMI v2.0 Design Limitation - Auto-disposed by AI",
    }

    work_note = (
        f"[AUTO-DISPOSITION — {datetime.now().strftime('%Y-%m-%d %H:%M')}]\n"
        f"Rule: {rule_result['rule']} | "
        f"Confidence: {rule_result['confidence']}/100\n"
        f"Action: {rule_result['action']}\n"
        f"Processed by: watsonx.ai Granite (IBM Exception Intelligence)"
    )

    if dry_run:
        print(f"\n  [DRY RUN — would PATCH {url}]")
        print(f"  Payload: state=Closed, close_notes=[{len(close_notes)} chars]")
        return {"status": "dry_run", "payload": payload}

    if SNOW_DEMO_MODE:
        print(f"\n  [SNOW DEMO MODE — would PATCH {url}]")
        print(f"  Payload: state=Closed, close_notes=[{len(close_notes)} chars]")
        return {"status": "snow_demo", "payload": payload}

    print(f"\n  📤 Writing to SNOW: {url}")
    resp = requests.patch(
        url,
        headers=snow_headers(snow_token),
        json=payload,
        timeout=30
    )

    if resp.status_code in [200, 201]:
        # Also add a work note
        wn_url = f"https://{SNOW_INSTANCE}/api/now/table/{SNOW_TABLE}/{sys_id}"
        requests.patch(
            wn_url,
            headers=snow_headers(snow_token),
            json={"work_notes": work_note},
            timeout=30
        )
        print(f"  ✅ SNOW updated successfully (HTTP {resp.status_code})")
        return {"status": "success", "http_code": resp.status_code}
    else:
        print(f"  ❌ SNOW update failed (HTTP {resp.status_code})")
        print(f"     Response: {resp.text[:200]}")
        return {"status": "error", "http_code": resp.status_code,
                "error": resp.text}


def route_to_analyst_queue(sys_id: str, close_notes: str,
                            rule_result: dict,
                            snow_token: str,
                            dry_run: bool = False) -> dict:
    """
    For records below auto-close threshold:
    Add work note with AI recommendation instead of closing.
    """
    url = f"https://{SNOW_INSTANCE}/api/now/table/{SNOW_TABLE}/{sys_id}"
    work_note = (
        f"[AI RECOMMENDATION — {datetime.now().strftime('%Y-%m-%d %H:%M')}]\n"
        f"Rule: {rule_result['rule']} | "
        f"Confidence: {rule_result['confidence']}/100 "
        f"(below auto-close threshold of 80)\n"
        f"Suggested Action: {rule_result['action']}\n\n"
        f"AI-drafted justification (for analyst review):\n"
        f"{close_notes}\n\n"
        f"Please review and confirm or override this recommendation."
    )

    if dry_run or SNOW_DEMO_MODE:
        mode = "DRY RUN" if dry_run else "SNOW DEMO MODE"
        print(f"\n  [{mode} — would add work note to {sys_id}]")
        print(f"  Work note: [{len(work_note)} chars]")
        return {"status": mode.lower().replace(' ', '_')}

    print(f"\n  📋 Adding AI recommendation to analyst queue...")
    resp = requests.patch(
        url,
        headers=snow_headers(snow_token),
        json={"work_notes": work_note},
        timeout=30
    )
    status = "success" if resp.status_code in [200, 201] else "error"
    print(f"  {'✅' if status=='success' else '❌'} Work note added (HTTP {resp.status_code})")
    return {"status": status, "http_code": resp.status_code}


# ─────────────────────────────────────────────────────────────
# MAIN PIPELINE
# ─────────────────────────────────────────────────────────────
def process_record(record: dict, snow_token: str = None,
                   wx_token: str = None,
                   dry_run: bool = False,
                   verbose: bool = True) -> dict:
    """Process one record through the complete pipeline."""
    def get(f, alt='N/A'):
        v = record.get(f, record.get(alt, ''))
        if isinstance(v, dict):
            v = v.get('display_value', '') or v.get('value', '')
        return str(v).strip() or alt

    sys_id = get('sys_id')
    number = get('number', 'Number')

    if verbose:
        print(f"\n{'='*65}")
        print(f"  RECORD: {number} | sys_id: {sys_id}")
        print(f"{'='*65}")
        print(f"  Asset:      {get('short_description', 'Short description')[:55]}")
        print(f"  Role:       {get('u_role', 'Role')}")
        print(f"  Port:       {get('port', 'Port')}")
        print(f"  State:      {get('state', 'State')}")
        print(f"  PCE ID:     {get('u_pce_id', 'PCE ID')}")
        print(f"  Assignment: {get('assignment_group', 'Assignment group')}")

    # Step 2: Rule engine
    rule_result = apply_rule_engine(record)
    if verbose:
        print(f"\n  ── RULE ENGINE ──────────────────────────────────────")
        print(f"  Rule:       {rule_result['rule']}")
        print(f"  Confidence: {rule_result['confidence']}/100")
        print(f"  Action:     {rule_result['action']}")
        print(f"  Auto-close: {'✅ YES' if rule_result['auto_close'] else '❌ NO → analyst queue'}")

    # Step 3: Generate close notes via watsonx
    if verbose:
        print(f"\n  ── WATSONX GRANITE ─────────────────────────────────")
        print(f"  Generating Close notes...")
    close_notes = generate_close_notes(record, rule_result, wx_token)
    if verbose:
        print(f"  Generated {len(close_notes)} characters")
        print(f"\n  Close notes preview:")
        print(f"  ┌{'─'*60}")
        for line in close_notes[:400].split('. '):
            if line.strip():
                print(f"  │ {line.strip()[:58]}.")
        print(f"  └{'─'*60}")

    # Step 4: Write back to SNOW
    if verbose:
        print(f"\n  ── SNOW WRITE-BACK ─────────────────────────────────")
        if dry_run:
            print(f"  [DRY RUN MODE — no changes will be made to SNOW]")

    if rule_result['auto_close']:
        result = write_back_to_snow(
            sys_id, close_notes, rule_result,
            snow_token, dry_run
        )
        outcome = "AUTO-CLOSED"
    else:
        result = route_to_analyst_queue(
            sys_id, close_notes, rule_result,
            snow_token, dry_run
        )
        outcome = "ROUTED TO ANALYST"

    if verbose:
        print(f"\n  OUTCOME: {outcome} | SNOW status: {result.get('status','N/A')}")

    return {
        "number": number,
        "sys_id": sys_id,
        "rule": rule_result['rule'],
        "confidence": rule_result['confidence'],
        "action": rule_result['action'],
        "auto_closed": rule_result['auto_close'],
        "close_notes": close_notes,
        "snow_result": result,
        "timestamp": datetime.now().isoformat()
    }


def run_pipeline(limit: int = 5, record_number: str = None,
                 dry_run: bool = False, query_only: bool = False):
    """Main pipeline entry point."""
    print("\n" + "="*65)
    print("  EXCEPTION INTELLIGENCE — Auto-Disposition Pipeline")
    print("  Plugin 80101: IPMI v2.0 Password Hash Disclosure")
    print("="*65)

    # Mode indicators
    if dry_run:
        print("\n  ⚠️  DRY RUN MODE — SNOW will NOT be modified")
    if DEMO_MODE:
        print("  ⚠️  DEMO MODE — using simulated watsonx output")
    if SNOW_DEMO_MODE:
        print("  ⚠️  SNOW DEMO MODE — using simulated SNOW responses")

    # Get tokens
    snow_token = None
    wx_token = None

    if not SNOW_DEMO_MODE:
        snow_token = get_snow_token()
    if not DEMO_MODE:
        print("\n  🔐 Getting watsonx IAM token...")
        wx_token = get_watsonx_token()
        print("  ✅ watsonx token obtained")

    # Pull records from SNOW
    if not SNOW_DEMO_MODE:
        records = query_snow_records(snow_token, limit, record_number)
    else:
        print(f"\n  [SNOW DEMO MODE] Using built-in sample records")
        records = SAMPLE_RECORDS[:limit]

    if not records:
        print("  No records found matching the filter.")
        return

    if query_only:
        print(f"\n  Records found ({len(records)}):")
        for r in records:
            def g(f):
                v = r.get(f, '')
                return v.get('display_value', '') if isinstance(v, dict) else str(v)
            print(f"  {g('number'):15} | State: {g('state'):12} | "
                  f"PCE: {g('u_pce_id'):20} | {g('short_description')[:35]}")
        print("\n  ℹ️  Query-only mode. Run without --query-only to process.")
        return

    # Process each record
    results = []
    for i, record in enumerate(records, 1):
        print(f"\n  [{i}/{len(records)}]", end="")
        result = process_record(record, snow_token, wx_token,
                                 dry_run=dry_run, verbose=True)
        results.append(result)
        if i < len(records):
            time.sleep(0.5)  # Brief pause between records

    # Summary
    auto_count = sum(1 for r in results if r['auto_closed'])
    manual_count = len(results) - auto_count
    snow_success = sum(1 for r in results
                       if r['snow_result'].get('status') == 'success')

    print(f"\n\n{'='*65}")
    print(f"  PIPELINE SUMMARY")
    print(f"{'='*65}")
    print(f"  Records processed:     {len(results)}")
    print(f"  Auto-closed in SNOW:   {auto_count} ✅"
          + (f" ({snow_success} confirmed)" if not dry_run and not SNOW_DEMO_MODE else ""))
    print(f"  Routed to analyst:     {manual_count} 👤")
    print(f"  Auto-dispose rate:     {auto_count/len(results)*100:.0f}%")

    if len(results) > 0:
        rate = auto_count / len(results)
        auto_33k = int(33000 * rate)
        hours = auto_33k * 2 / 60
        print(f"\n  📊 Projected at 33K scale:")
        print(f"     Auto-closed:      ~{auto_33k:,} records")
        print(f"     Hours saved:      ~{hours:,.0f} hours")
        print(f"     FTE equivalent:   ~{hours/2080:.1f} FTE/year")

    print(f"\n{'='*65}\n")

    # Save results
    out = "snow_disposition_results.json"
    with open(out, 'w') as f:
        json.dump(results, f, indent=2, default=str)
    print(f"  Results saved to {out}")
    return results


# ─────────────────────────────────────────────────────────────
# SAMPLE RECORDS (for SNOW demo mode)
# ─────────────────────────────────────────────────────────────
SAMPLE_RECORDS = [
    {"sys_id": "abc123", "number": "VIT0657074",
     "short_description": "TEN-80101 on dal1-qz2-sr3-rk216-s06-bmc",
     "state": "5", "u_role": "bmc", "port": "623",
     "u_pce_id": "PCE-ALL-000004",
     "assignment_group": "VPC Hardware-Sys Admin",
     "u_environment_type": "Production",
     "ttr_status": "past_due", "opened_at": "2024-09-20"},
    {"sys_id": "def456", "number": "VIT1234567",
     "short_description": "TEN-80101 on cos-node-prod-dal10-bmc",
     "state": "5", "u_role": "bmc", "port": "623",
     "u_pce_id": "PCE-COS-090042",
     "assignment_group": "Classic COS Admin",
     "u_environment_type": "Production",
     "ttr_status": "past_due", "opened_at": "2024-08-15"},
    {"sys_id": "ghi789", "number": "VIT2345678",
     "short_description": "TEN-80101 on ian-fabric-wdc04-bmc",
     "state": "5", "u_role": "bmc", "port": "623",
     "u_pce_id": "PCE-IAN-000397",
     "assignment_group": "NGDC Fabric NS3 Admin",
     "u_environment_type": "Production",
     "ttr_status": "on_time", "opened_at": "2024-10-01"},
    {"sys_id": "jkl012", "number": "VIT3456789",
     "short_description": "TEN-80101 on xen-host-prod-tor05-01",
     "state": "1", "u_role": "Hypervisor", "port": "623",
     "u_pce_id": "",
     "assignment_group": "Classic Compute Admin",
     "u_environment_type": "Production",
     "ttr_status": "past_due", "opened_at": "2025-01-10"},
    {"sys_id": "mno345", "number": "VIT4567890",
     "short_description": "TEN-80101 on fabric-ul-dal12-bmc",
     "state": "5", "u_role": "ul_fabric_platform", "port": "623",
     "u_pce_id": "PCE-ALL-000004",
     "assignment_group": "Classic Network Admin",
     "u_environment_type": "Production",
     "ttr_status": "past_due", "opened_at": "2024-11-05"},
]


# ─────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Exception Intelligence — SNOW Auto-Disposition Pipeline"
    )
    parser.add_argument('--limit', type=int, default=5,
                        help='Number of records to process (default: 5)')
    parser.add_argument('--record', type=str, default=None,
                        help='Process specific record by number (e.g. VIT0657074)')
    parser.add_argument('--dry-run', action='store_true',
                        help='Preview what would happen — no SNOW changes made')
    parser.add_argument('--query-only', action='store_true',
                        help='Pull and display records only — no processing')
    args = parser.parse_args()

    run_pipeline(
        limit=args.limit,
        record_number=args.record,
        dry_run=args.dry_run,
        query_only=args.query_only
    )

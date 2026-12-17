"""
Historical synthetic simulation placeholder.

The earlier prototype included a configured hosted-model deployment endpoint,
hand-authored labels, and output language implying that no real threats were
suppressed. Those elements are not suitable as evidence of model safety or
production performance, so the live-scoring prototype is intentionally not
published in executable form.

The 100-row synthetic input is retained only as an illustrative fixture.
Its expected labels are scenario assumptions, not independently adjudicated
ground truth. It must not be used to estimate precision, recall, false-positive
suppression performance, missed-threat rates, or production-scale savings.

This file makes no network calls and does not suppress findings or create
ServiceNow tickets.
"""

def main():
    raise SystemExit(
        "This is a documentation placeholder, not a validated classifier. "
        "See data/security_center_simulated_input.csv and README.md."
    )

if __name__ == "__main__":
    main()

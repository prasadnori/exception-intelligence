"""
Archived integration placeholder for the public research repository.

The original prototype connected to an enterprise ServiceNow instance and
could update vulnerability records. It also contained environment-specific
identifiers and sample asset references. Those implementation details are
intentionally not published here.

This file is deliberately non-operational. It performs no network requests,
does not authenticate, and cannot read or modify ServiceNow records.

For the paper, the integration point is described conceptually: after scanner
finding-to-CMDB asset matching and before ticket creation, an authorized,
current, scope-matched enterprise risk decision may be surfaced for human
review. No automated closure or exception creation is implemented by this
public artifact.
"""

def main():
    raise SystemExit(
        "The enterprise integration is not included in this public repository. "
        "See README.md for scope and safety limitations."
    )

if __name__ == "__main__":
    main()

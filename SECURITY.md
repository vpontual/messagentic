# Security policy

Messagentic is a draft and hasn't had an external audit. Don't rely on it for anything you
couldn't afford to have read or disrupted.

## Reporting a vulnerability

Please report privately through the repository's **security advisory** feature
("Report a vulnerability"), not in a public issue. Include steps to reproduce and the
version (commit) you tested. We'll acknowledge within a week and agree a disclosure date
with you; credit is given unless you prefer otherwise.

## Scope

In scope: the protocol (docs/SPEC.md), the reference node (`node/`), the Docker image and
the deployment defaults in `deploy/`.

Known limitations are listed in [SPEC §10](docs/SPEC.md#10-known-limitations-of-draft-01-and-the-plan-for-draft-02); reports that sharpen or break
those assumptions are welcome too.

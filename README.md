# oci-ootb-vault-rotation-check

**Category: OOTB project - wires built-in (native) OCI services, with a
custom gate around them.** The secret-rotation pipeline itself is 100%
native OCI:

1. **OCI Vault** - secrets with native scheduled rotation (e.g. against an
   Autonomous Database target system).
2. **OCI Monitoring** - Vault emits rotation success/failure metrics.
3. **Monitoring alarm + Notifications** - an alarm pages someone when a
   rotation fails.

## What is custom code vs native configuration

- Native configuration: everything above. `terraform/main.tf` shows the
  wiring as a TEMPLATE ONLY - it has NOT been validated with
  `terraform plan`/`apply` and was never run against a tenancy.
- Custom code (`vrc_check/`, Python stdlib only): a compliance gate that
  reads a Vault secrets export and fails CI when rotation posture drifts
  from policy. This is the part that ran - locally and in GitHub Actions.

## Gate rules

| Rule | Severity | Fires when |
| --- | --- | --- |
| VRC001 | CRITICAL (ACTIVE) / MEDIUM (DISABLED) | a secret has rotation disabled |
| VRC002 | HIGH | rotation interval exceeds the 90-day policy cap |
| VRC003 | HIGH | a secret is past its rotation schedule (rotation silently failing) |
| VRC004 | MEDIUM | no alarm watches rotation failures |

Secrets in PENDING_DELETION are skipped. Exit codes: `0` clean, `2`
findings, `3` usage/input error.

## What actually ran vs what did not

- Ran: the gate (`python -m vrc_check ...`) on synthetic secrets exports,
  21 unit tests, and CI on Python 3.10/3.11/3.12 with demo steps that must
  exit 2 (messy) and 0 (clean).
- Did NOT run: anything against a live OCI tenancy. The `examples/` JSON is
  synthetic data in the shape of a Vault secrets listing. The Terraform
  file is a wiring sketch for a future live setup, not an applied
  configuration.

## Run it

```
python -m vrc_check run-all examples/secrets_messy.json   # 4 findings, exit 2
python -m vrc_check run-all examples/secrets_clean.json   # clean, exit 0
```

## Test it

```
python -m unittest discover -s tests -v
```

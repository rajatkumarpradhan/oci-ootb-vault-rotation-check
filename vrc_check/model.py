"""Load and validate a synthetic OCI Vault secrets export."""
import json
import os

REQUIRED_SECRET = ("id", "name", "state", "rotation", "last_rotated_days")
REQUIRED_ROTATION = ("enabled", "interval_days")
STATES = ("ACTIVE", "DISABLED", "PENDING_DELETION")


class LoadError(Exception):
    pass


def load(path):
    if not os.path.exists(path):
        raise LoadError("missing file: %s" % path)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except json.JSONDecodeError as exc:
        raise LoadError("bad JSON in %s: %s" % (path, exc))
    if not isinstance(doc, dict) or not isinstance(doc.get("secrets"), list):
        raise LoadError("export must be an object with a 'secrets' list")
    for i, secret in enumerate(doc["secrets"]):
        for field in REQUIRED_SECRET:
            if field not in secret:
                raise LoadError("secrets[%d] missing field %r" % (i, field))
        if secret["state"] not in STATES:
            raise LoadError("secrets[%d] has unknown state %r" % (i, secret["state"]))
        for field in REQUIRED_ROTATION:
            if field not in secret["rotation"]:
                raise LoadError("secrets[%d].rotation missing field %r" % (i, field))
        if secret["rotation"]["enabled"] and secret["rotation"]["interval_days"] <= 0:
            raise LoadError("secrets[%d].rotation.interval_days must be positive" % i)
    return doc

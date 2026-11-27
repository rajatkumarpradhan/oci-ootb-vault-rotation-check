"""Rotation compliance rules over a synthetic OCI Vault secrets export."""

RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

POLICY_MAX_DAYS = 90


class Finding:
    def __init__(self, rule, severity, message):
        self.rule = rule
        self.severity = severity
        self.message = message

    def line(self):
        return "[%-8s] %s %s" % (self.severity, self.rule, self.message)


def check(doc):
    findings = []
    alarm = doc.get("rotation_alarm", False)
    for secret in doc["secrets"]:
        name = secret["name"]
        if secret["state"] == "PENDING_DELETION":
            continue

        rotation = secret["rotation"]
        if not rotation["enabled"]:
            sev = "CRITICAL" if secret["state"] == "ACTIVE" else "MEDIUM"
            findings.append(Finding("VRC001", sev,
                "secret %r has rotation disabled; credentials never change"
                % name))
            continue

        interval = rotation["interval_days"]
        if interval > POLICY_MAX_DAYS:
            findings.append(Finding("VRC002", "HIGH",
                "secret %r rotates every %d days; policy caps rotation at %d "
                "days" % (name, interval, POLICY_MAX_DAYS)))

        overdue = secret["last_rotated_days"] - interval
        if overdue > 0:
            findings.append(Finding("VRC003", "HIGH",
                "secret %r is %d day(s) past its rotation schedule; rotation "
                "may be failing silently" % (name, overdue)))

    rotating = [s for s in doc["secrets"]
                if s["state"] != "PENDING_DELETION" and s["rotation"]["enabled"]]
    if rotating and not alarm:
        findings.append(Finding("VRC004", "MEDIUM",
            "no alarm watches rotation failures across %d rotating secret(s); "
            "a broken rotation job would page nobody" % len(rotating)))

    return findings


def sort_key(f):
    return (RANK[f.severity], f.rule, f.message)


def run_all(doc):
    findings = check(doc)
    findings.sort(key=sort_key)
    return findings

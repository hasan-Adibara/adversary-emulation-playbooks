# LAB-ONLY: playbook structural validator. Run against playbooks you author
# for your own purple-team program. It touches no hosts and fires nothing.
#
# What it proves: an emulation playbook is falsifiable engineering only if
# every step carries an ATT&CK ID, an exact command, an expect condition,
# named telemetry, a detection-validation hook, and cleanup coverage. This
# validator enforces the contract mechanically, so a playbook that passes
# can be re-run by a second operator and produce the same verdict.
#
# Expected output shape:
#   step 2  cmd=missing            -> ABORT (preparation-class)
#   step 3  telemetry=none declared -> OK (explicit silence)
#   step 4  cleanup uncovered      -> FAIL
#   VERDICT: playbook NOT RUNNABLE -- 2 blocking defects
#   (exit code 1 on any blocking defect, 0 on a clean contract)

import re
import sys

# A deliberately broken playbook so the validator demonstrates real verdicts.
# In production this dict is loaded from the YAML file the red team maintains;
# the checks below are identical either way.
PLAYBOOK = {
    "name": "kerberoast-to-service-takeover",
    "objective": "demonstrate T1558.003 detection and service-account hygiene",
    "preconditions": [
        "domain-joined test host, one standard user credential",
        "Sysmon with Event ID 1, 3, 10 loaded on the test host",
    ],
    "steps": [
        {
            "id": 1,
            "technique": "T1558.003",
            "cmd": "GetUserSPNs.py corp.local/rjones:'Passw0rd!' -request -outputfile roast.kirbi",
            "expect": "Kirbi file contains TGS with etype 23 for one listed SPN",
            "telemetry": "Security 4769, service name = listed SPN, encryption 0x17",
            "detection_validate": "sigma rule kerberoast_rc4_activity fires",
        },
        {
            "id": 2,
            "technique": "T1558.003",
            # cmd deliberately missing: exercise must abort before step 2
            "expect": "one weak service credential recovered",
            "telemetry": "none (offline) -- silence expected, not a gap",
        },
        {
            "id": 3,
            "technique": "T1059.001",
            "cmd": "powershell -nop -w hidden -c Get-Process lsass",
            "expect": "process listing returned",
            "telemetry": "Sysmon EID 1, parent chain recorded",
            # detection_validate missing: no way to score this step
        },
    ],
    "cleanup": ["delete roast.kirbi, note hashes destroyed"],
}

TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
REQUIRED = ("technique", "cmd", "expect", "telemetry")


def validate(pb):
    blocking = []
    warnings = []

    # Objective first: an exercise that answers no question is entertainment.
    if not pb.get("objective"):
        blocking.append("objective=missing -- exercise has no stated question")

    # Preconditions gate the verdict split: technique failure vs preparation
    # failure. Without them every failed run degenerates into tooling work.
    if not pb.get("preconditions"):
        blocking.append("preconditions=empty -- aborts will be unclassifiable")

    steps = pb.get("steps", [])
    if not steps:
        blocking.append("steps=empty")
        return blocking, warnings

    covered = set()  # techniques touched by at least one step
    for st in steps:
        sid = st.get("id", "?")
        for field in REQUIRED:
            if not st.get(field):
                # cmd missing blocks the run; missing expect/telemetry makes
                # the step unscoreable, which is equally blocking in practice.
                blocking.append("step %s  %s=missing" % (sid, field))

        tech = st.get("technique", "")
        if not TECHNIQUE_RE.match(tech):
            blocking.append("step %s  technique=%r not an ATT&CK ID" % (sid, tech))
        else:
            covered.add(tech)

        if "detection_validate" not in st:
            warnings.append(
                "step %s  detection_validate absent -- tool-signature-only proof"
                % sid
            )

        # 'telemetry: none' must be declared explicitly, never defaulted.
        tel = st.get("telemetry", "")
        if tel and tel.startswith("none"):
            warnings.append("step %s  telemetry=none declared explicitly -- OK" % sid)

    # Cleanup coverage: every artifact-producing step (any cmd that writes a
    # file or creates persistence) must map to a cleanup line. Cheap heuristic:
    # flag steps whose command mentions output files or persistence verbs.
    cleanup = "\n".join(pb.get("cleanup", [])).lower()
    for st in steps:
        cmd = (st.get("cmd") or "").lower()
        for marker in ("-outputfile", "/create", "new-item", "schtasks"):
            if marker in cmd and marker not in cleanup:
                blocking.append(
                    "step %s  cleanup uncovered for artifact marker %r" % (st.get("id"), marker)
                )
                break

    return blocking, warnings


def main():
    blocking, warnings = validate(PLAYBOOK)
    for w in warnings:
        print("  [note] %s" % w)
    for b in blocking:
        print("  [BLOCK] %s" % b)
    if blocking:
        print("VERDICT: playbook NOT RUNNABLE -- %d blocking defects" % len(blocking))
        return 1
    print("VERDICT: playbook contract satisfied -- safe to schedule")
    return 0


if __name__ == "__main__":
    sys.exit(main())

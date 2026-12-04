# Adversary Emulation Playbooks

Structured playbooks for emulating specific adversary behaviors end-to-end â€” built for purple-team validation, not noise generation.

## Playbook format
Each playbook is a complete attack chain with:
- **Objective** (what the emulation proves)
- **ATT&CK technique chain** (tactics, techniques, expected telemetry per step)
- **Preconditions** (access, infrastructure, permissions â€” so it's repeatable)
- **Execution steps** with concrete commands and expected outputs
- **Detection validation point** per step: what the blue team should have seen, in which log
- **Cleanup** (the step everyone forgets)

## Included playbooks
1. Initial access via phish â†’ foothold â†’ discovery â†’ C2 â†’ objective (the classic, done with logging fidelity)
2. Valid accounts path: no exploit, pure credential abuse â€” usually the most realistic and the most embarrassing for the org
3. Supply-chain flavored path: trusted internal distribution channel abused (labs/authorized only)
4. Internal recon-heavy path: for environments where detection of discovery is the actual test

## How to run them with a blue team
The value is the validation loop: run â†’ compare telemetry â†’ tune â†’ re-run. A playbook run without the detection conversation is theater. Each playbook ends with the debrief questions that produce real detection rules.

## Authorized environments only


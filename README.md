# Adversary Emulation Playbooks

Structured playbooks for emulating adversary behavior end to end, written for purple-team validation. The design constraint that shapes everything here: an emulation that produces noise instead of evidence is theater, and most emulation programs are theater.

## What separates emulation from pentesting

A pentest answers "can someone get in." An emulation answers "if this specific adversary operated here, what would we see, and when." The second question requires fidelity to a defined behavior chain - which means preconditions, expected telemetry, and a validation point at each step. Without those three things, you are not emulating an adversary; you are running a pentest with extra paperwork.

## Playbook structure

Every playbook in this library carries the same seven fields, and each field exists because its absence has caused a failed exercise:

**Objective** - the measurable end state, not activity. "Obtain access to the customer PII dataset via the path a ransomware operator would use" - not "test detection capabilities." An objective you cannot grade makes the whole exercise ungradeable.

**ATT&CK chain with expected telemetry per step** - each technique in the chain is paired with the log source and event fields it should generate. This pairing is the heart of the exercise: it turns the run into a sequence of checkable hypotheses instead of a story.

**Preconditions** - access level, infrastructure, and permissions required. Documenting preconditions is what makes the playbook repeatable and what makes a skipped step visible.

**Execution steps** - concrete commands and expected outputs, with the human variant noted where it differs from the tool variant. Tool-generated telemetry and operator-generated telemetry differ, and defenses tuned only to tool artifacts get bypassed by humans.

**Validation point per step** - the explicit question "what should the blue team have seen by now, in which log?" Answered during the exercise, not in the debrief, because a missed detection found on Friday is stale data by Monday.

**Cleanup** - the field everyone forgets. Persistence artifacts, created accounts, and added certificates must be enumerated in the playbook itself, so teardown is a checklist item rather than memory.

## Included chains

**The phish-to-objective chain** - initial access through a phish, foothold, discovery, C2, objective. Executed with full logging fidelity, this is the calibration exercise: it tells you the actual time-to-detection for your most likely adversary, and that number drives more security decisions than any compliance framework.

**The valid-accounts chain** - no exploit anywhere. Pure credential abuse through paths the environment legitimately permits. This is usually the most realistic chain and the most uncomfortable one, because everything it does is technically authorized behavior. If your detection stack cannot distinguish a legitimate admin from an adversary with a stolen admin credential, this exercise demonstrates why behavioral detection matters more than malware detection.

**The internal-recon-heavy chain** - for environments where the actual test question is discovery detection. Slow, noisy-on-purpose reconnaissance to map exactly which discovery behaviors generate telemetry and which are invisible. The output is a visibility map, and the visibility gaps it exposes are procurement arguments more honest than any vendor benchmark.

## Running it with a blue team

The validation loop is the product: run, compare telemetry against expectations, tune, re-run. A run without the detection conversation produces a log of activities and no improvements. Each playbook ends with debrief questions built to produce rules: for every step where detection was absent, was it a data gap (nothing collected), a visibility gap (collected but not visible), or a tuning gap (visible but not alertable)? The three answers route to three different owners - a logging project, a SIEM change, or a rule backlog - and conflating them is why post-exercise remediation lists stall.

## Cadence

Monthly and focused beats quarterly and sprawling. One technique family per session, with the SOC analysts who own the rules in the room. Exercises without the people who maintain the detections are demos, and demos do not improve detection.

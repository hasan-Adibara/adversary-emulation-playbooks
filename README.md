# Adversary Emulation Playbooks

An adversary emulation playbook is a complete attack chain written so that
another operator can execute it and a defender can validate detection against
it, repeatably. These playbooks are built for purple-team validation, not
noise generation, and each one exists because a real engagement or detection
program needed that specific chain tested end to end.

## Playbook format

Each playbook is a complete chain with a fixed skeleton. The objective states
what the emulation proves, in terms a program manager can evaluate. The ATT&CK
technique chain lists tactics, techniques, and expected telemetry per step, so
the defender knows what to look for before anything runs. Preconditions state
the access, infrastructure, and permissions required, which is what makes the
playbook repeatable rather than a war story. Execution steps carry concrete
commands with expected outputs, written to survive being run by someone who
was not in the room. Each step carries a detection validation point: what the
blue team should have seen and in which log. Cleanup is a named step, because
it is the one everyone forgets, and an emulation that leaves artifacts behind
corrupts the next exercise.

## Included playbooks

The classic chain runs initial access through phish to foothold, discovery,
C2, and objective, executed with logging fidelity as the point: the exercise
is only as valuable as the telemetry it generates honestly. The valid accounts
path uses no exploit at all, pure credential abuse from
valid-but-low-privileged identities, and it is usually both the most realistic
chain and the most embarrassing result for the organization, because every
control it defeats is an assumption the organization held rather than a
vulnerability it missed. The supply-chain flavored path abuses a trusted
internal distribution channel (labs and authorized environments only) and
exists because detection programs systematically under-telescope traffic that
originates from trusted internal sources. The internal recon-heavy path is for
environments where detection of discovery is the actual test, and it runs
slowly and deliberately to generate the baseline noise a detection team needs
to tune against.

## How to run them with a blue team

The value is the validation loop: run, compare telemetry, tune, re-run. A
playbook run without the detection conversation is theater with extra steps.
The operational pattern that works: the operator executes a step and pauses,
the SOC searches blind (no hints about what ran), the results are compared at
the validation point, and the delta between what should have been seen and
what was seen becomes the tuning backlog. Each playbook ends with the debrief
questions that produce real rules: which telemetry was present but not
collected, which was collected but not retained, which was retained but not
detected, and which step produced no telemetry at all. Those four answers are
the difference between a coverage slide and a coverage program.

## Adaptation notes

Playbooks are starting points, not scripts. On each engagement I adapt the
chain to the client's threat model: the techniques stay within the emulated
adversary's repertoire, but the delivery, the targets, and the objectives
change to match the environment. The playbook format survives adaptation
precisely because preconditions and telemetry expectations are explicit;
changing the environment means re-deriving those two sections, and the
re-derivation is where most adaptation mistakes surface.

## Scope and authorization

Execution requires written authorization for the environment, the techniques,
and the blue team coordination model, including blind-search agreements and
stop conditions. The supply-chain flavored playbook in particular runs only in
lab or explicitly authorized configurations, and cleanup steps are mandatory,
not advisory.

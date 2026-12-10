# An adversary emulation playbook that cannot be run twice by two different people is a war story with formatting

Reproducibility is the entire value of emulation: an attack that happened once proves nothing, but an attack that can be re-run makes its telemetry predictable and lets you hold a defender to a specific answer about whether they saw it. The industry treats emulation as theater for attack demonstrations. I treat it as the only honest instrument for measuring whether a detection program works, because a pentest report proves a vulnerability once, while a playbook proves a detection either every time or never. That distinction has a hard engineering edge: reproducibility means preconditions, commands, expected outputs, expected telemetry, and cleanup -- stated precisely enough that the second run tests the environment, not the operator's memory. This repo holds the playbooks I run against telecom-scale estates, and what follows is the reasoning that shaped them.

## The rehearsal gap: a model for what emulation actually measures

Before the format, the model that decides what these exercises are worth: call it the rehearsal gap. A defender's real capability is not what their tools can do -- it is what their team does under a realistic rehearsal, and the gap between those two things is where security budgets disappear. Every layer between "the EDR vendor claims coverage" and "an analyst pages the on-call at 2 a.m. for this event" widens the rehearsal gap: agent deployment differences, channel onboarding, rule tuning, queue staffing, runbook existence. Emulation is the instrument that measures the gap directly, because it is the only method that walks into the environment carrying its own answer key -- the playbook states, per step, exactly what telemetry should exist, and the exercise's verdict is simply whether the environment matched the answer key. An exercise that runs only the technique produces a measurement of the first layer (does the sensor fire), which is the layer that was never actually in doubt. An exercise that runs the chain with validation points and a named human on the other end measures all five layers at once -- and that is why full-chain exercises with real analysts on shift are worth more than a hundred atomic tests: they measure the team, not the catalog. The gap model also prices the exercise itself: a chain with five steps and five validation points costs an afternoon of red-side time and produces five measurements; a pentest costs two weeks and produces one narrative. As instruments go, it is the cheapest honest one the industry has.

## The playbook is a contract, not a script

Every playbook here carries a fixed skeleton, and the skeleton is the point: objective, ATT&CK technique chain with expected telemetry per step, preconditions, execution steps with exact commands, detection validation points, and cleanup as a named step. The preconditions section is what separates engineering from storytelling. Access, infrastructure state, logging state, and permissions are stated before anything runs, so when a step fails you know whether the technique failed or the environment was not prepared. A concrete skeleton for the credential-access stage:

```
# playbook: kerberoast -> offline crack -> service takeover
objective: demonstrate T1558.003 detection and service-account hygiene
preconditions:
  - domain-joined test host, one standard user credential
  - Sysmon with Event ID 1, 3, 10 loaded on the test host
  - Security event channel 4769 forwarded to SIEM
  - written approval for up to 3 service account TGS requests
steps:
  - id: 1
    cmd: GetUserSPNs.py corp.local/rjones:'<test-pass>' -request -outputfile roast.kirbi
    expect: Kirbi file contains TGS with etype 23 for one listed SPN
    telemetry: Security 4769, service name = listed SPN, encryption 0x17
    detection_validate: sigma rule "kerberoast_rc4_activity" fires
  - id: 2
    cmd: hashcat -m 13100 roast.hash <wordlist> -r rules/dive.rule
    expect: one weak service credential recovered
    telemetry: none (offline) -- document explicitly
cleanup:
  - delete roast.kirbi, note hashes destroyed, no artifacts on target
```

The `telemetry: none` line on the offline step is doing real work: it tells the blue team the operation deliberately has no network telemetry, so silence during that step is expected and not a gap.

A precondition script converts "we thought logging was on" from a post-mortem sentence into a pre-flight failure with an owner. The second time an exercise aborts on a broken agent, the organization starts monitoring agent health as a first-class metric -- which is the quiet way emulation programs improve the estate without testing anything.

## Why the precondition script matters

The organizational meaning runs deeper than the script. A playbook with stated preconditions creates an obligation on the blue side to have the environment ready, which surfaces logging gaps a week early at the cost of an email instead of a war room. Half the "detection gaps" discovered in purple exercises are preparation gaps that a preconditions section would have caught. And the precondition check is a script, not a claim -- it runs before step 1 and aborts the exercise on failure:

```
:: precondition check (run on test host before any technique)
wevtutil el | findstr /i sysmon                         && echo SYSMON_CHANNEL_OK
wevtutil qe Microsoft-Windows-Sysmon/Operational /c:1 /f:text >nul 2>&1 && echo SYSMON_LIVE
auditpol /get /subcategory:"Process Creation" | findstr /i "Success"
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell /v EnableScriptBlockLogging
:: any line that fails = environment not prepared; abort and file
:: a preparation ticket, not a detection ticket
```

## Expected telemetry is the actual product

The most under-appreciated field in any playbook is the per-step list of what the defender should have seen, in which log, with which fields. When I execute a suspicious parent-child PowerShell chain, the playbook states the channel (`Microsoft-Windows-PowerShell/Operational`), the event IDs (4103 module logging, 4104 scriptblock), the fields that carry signal (`ScriptBlockText` fragments, `HostApplication`), and the noise profile around them. This converts the exercise from "did you catch me" -- which devolves into argument -- into "here are five specific events; show me yours." The effect audits the pipeline, not the analyst. If the event never landed in the SIEM, the exercise found an onboarding failure, not a detection failure, and those two problems have different owners, budgets, and fixes. Programs that skip this step routinely tune detections that were never receiving data, which is tuning theater.

## The operator decision path: forks that decide what the exercise proves

Fork one, planning the program: emulate the actor everyone is talking about, or the actor who targets your sector? The tempting option is the headline actor -- current reporting, exciting TTPs, a narrative the CISO recognizes. Wrong turn when the sector does not match: a financial-crime crew's tradecraft validates nothing about a telecom estate's real exposure, and you will spend the exercise budget measuring your defenses against a threat that will never point at you. Start from the actors whose targeting overlaps your sector and your actual technology estate; the headline actor can be a stretch goal, not the opening act. Fork three, the variant fork, and the one that separates serious programs from theater: the tool fires and the detection fires, and the tempting conclusion is "we detect T1003.001." Wrong turn -- you have validated the tool signature, not the technique, and the next real intruder will not be running last quarter's public tool. The two-variant rule exists for exactly this moment: the same chain runs again with the human variant (different LOLBin, different cadence, different account context), and the comparison between the two runs is the exercise's actual result. The discipline across all three forks is the same: decide what question the exercise answers before running it, because an exercise that answers a question nobody asked is entertainment with a report.

## Emulate the human, not the tool

Every chain here follows the two-variant rule: run the technique the way the public tool does it, then run it the way a careful human would. Tools stamp fingerprints into everything -- default jitter, default user agents, predictable callback intervals, compile artifacts. Detections tuned against tool behavior produce teams who are confident and defenseless. The human variant keeps the technique and changes the mechanism: a different process-injection flavor, a different LOLBin (`mshta.exe` instead of `regsvr32.exe`), a slower cadence, credentials used from a host the user actually touches. The lesson is uncomfortable and necessary: most detections in most SOCs are tool detections wearing technique costumes. When the human variant sails through a SOC that blocked the tool variant, what has the program actually learned? Where its real boundary is -- and that knowledge is worth more than the exercise budget. One engagement sticks: in manufacturing, the client's EDR blocked the well-known dump utility on the first run; the same LSASS access via an in-house compiled binary with a stock API sequence went through unimpeded on the second. The playbook format is what made that comparison possible in the same afternoon -- same preconditions, same validation points, one variable changed.

## The valid-accounts chain is the one that matters

Supply-chain and zero-day flavored chains get the attention, but the chain that runs initial access through valid credentials -- phishing-harvested, sprayed, or bought -- is both the most realistic and the most damning. No exploit fires. Every control it defeats was an assumption the organization held: that MFA covers the path it actually takes, that conditional access evaluates what it claims to, that VPN authentication means the session is trusted. Running that chain end to end tells you which of your security spend is protecting against a threat model you do not have. The meaning is budget honesty: organizations fund controls for the attacks that impress them and get breached by the attacks that bore them, and emulation with a valid-accounts chain is the instrument that exposes the difference in a single afternoon.

## Chains beat technique samples

There is a persistent temptation to emulate one technique at a time, because it is cheaper to schedule. It is also mostly wasted effort. Techniques behave differently inside a chain than in isolation: a T1059 execution that is loud on its own becomes quiet when its parent is a legitimate document flow; a credential dump that alerts in a lab vanishes in the noise of a domain where admins legitimately run dumpers for maintenance. The chain is the honest context. The table below is how I structure a full-chain playbook's validation spine:

| Chain step | Technique | Primary artifact | Defender telemetry | Context that changes detection |
|---|---|---|---|---|
| foothold | T1566.002 link in mail | URL click, LOLBin spawn | proxy log, 4688 parent=WinWord | parent is legit Office flow |
| staging | T1105 payload fetch | outbound HTTPS to CDN | proxy, Sysmon EID 3 | domain categorized clean |
| escalation | T1053.005 scheduled task | schtasks /create | 4698, Sysmon EID 1 | admin task noise high on servers |
| credential | T1003.001 LSASS read | handle 0x1010 request | Sysmon EID 10 | maintenance tooling noise |
| impact | T1021 + data staging | admin share access | 5140/5145 share access | legitimate admin workflows |

Detection programs validated technique-by-technique systematically overestimate themselves, because they validated in the easiest possible context. Chains produce the realistic context that changes detection behavior, and the playbook format -- objective, preconditions, validation points -- is what makes chains safe to run in production estates. The opsec accounting for the red side follows the same logic as any live operation, with one difference that matters: an emulation is declared, so the noise budget is spent on realism rather than stealth -- but realism has its own ceiling, because a chain run at full production realism in an estate with a real SOC will trigger real incident response, and the exercise design must decide in advance whether that is a success or a stop condition. The loudest step in any chain, reliably, is the credential-access stage: LSASS-class behavior sits in the noisiest part of every baseline, and the playbook schedules it with the client informed rather than hoping the sensor sleeps.

## Failure modes: how exercises mislead the teams running them

Each stage has a lying mode, and the wrong interpretation corrupts the program. The technique fails to execute: the playbook's preconditions exist so the verdict is mechanical -- if the precondition script passed, the failure is a technique finding; if it failed, the failure is a preparation ticket -- and the wrong recovery is "fix the technique until it works," which silently converts a telemetry finding into a tooling project. The detection never fires while the events demonstrably exist: the wrong recovery is "the detection program has a gap" and a rule-writing sprint; the right one is checking whether the events reached the SIEM first, because onboarding failures and detection failures have different owners and the sprint fixes the wrong one. The detection fires instantly and the team celebrates: the celebration is premature until the human variant has run, because the tool variant firing proves the signature, not the technique. And the slowest failure: the playbook passes every quarter with no changes and no failures, and the delta report becomes a rubber stamp. A validation program that never breaks is not measuring anymore -- agent upgrades, SIEM migrations, and parser changes guarantee drift, so a quarter with zero deltas means the probes have stopped reaching the parts of the estate that changed. The recovery is boring and mandatory: rotate the sample hosts, re-run after every agent migration, and treat an unchanged quarterly result as suspect rather than reassuring. Emulation's whole value is that it can fail; a program arranged so it cannot is decoration on a schedule.

## Cleanup and repeatability are detection problems too

Cleanup is a named step because it is the one everyone forgets, and forgotten artifacts corrupt the next exercise: a persistence key left from last quarter's emulation makes this quarter's defender chase a ghost or, worse, learn to ignore that registry location entirely. I verify cleanup with the same rigor as execution -- enumerate what was created, verify removal, record both lists. The deeper point: emulations train defenders in pattern, and a stale artifact trains your SOC to disbelieve true positives. And repeatability is the feature that compounds: run the same chain this quarter and last quarter, and the delta is your detection program's actual progress report -- new detections firing, old ones broken by an agent upgrade, telemetry that silently disappeared. Security programs measure themselves in tool purchases; emulation measures them in what actually got seen. Those two numbers diverge every time, and only one is real.

If your attack chain cannot be run twice and produce the same argument, you have not built a playbook -- you have built a demo, and demos are for selling, not for defending.
State the defense at full strength before challenging it. A purple program that runs emulation well has: technique-to-telemetry mappings validated
## The dialectic: the strongest defense, stated honestly

State the defense at full strength before challenging it. A purple program that runs emulation well has: technique-to-telemetry mappings validated against the SIEM before the exercise, precondition scripts that assert the environment state each step assumes, a frozen hash and command set for every run so re-runs are byte-identical,. Done that way, emulation is falsification science: the defender's claim "we would see this" becomes a testable statement. I have run against two teams built this way, and their detection rates were real.

The bypass evolution against that program is where my honesty is required. A validated detection mapping covers the technique as documented -- and the contract assumes the operator runs the public tool. The moment an intrusion set writes its own implant, every validated mapping of, say, T1055 evaporates: the telemetry the rule keys on was an artifact of the public tool, not the technique.  Third rung: precondition scripts assert state but not context; a step validated on a lab host proves nothing about the branch office host whose EDR agent has been dead for months. Green scorecard, dead agent, silent fleet.

Where does the defense genuinely hold? On the commodity layer. Public-tool emulation validated properly catches most real intrusions,. It cannot hold against what nobody modeled, and pretending otherwise is how programs rot.

## End-to-end trace: one technique, from contract to verdict

Follow one artifact: T1003.001, LSASS memory access, run as an emulation step.

1. Contract. The playbook records the technique ID, the tool (comsvcs.dll MiniDump via rundll32), the precondition (local admin held, EDR in protect-not-prevent mode), and the expected telemetry: Sysmon Event ID 10, TargetImage lsass.exe, GrantedAccess 0x1010. Transition: intent becomes a measurable claim.
2. Precondition assert. The runner checks agent health, the Sysmon config hash, and admin context. Transition: assumption becomes a verified fact -- or the step aborts, which is the point.
3. Execution. The command runs once, timestamped, from a named host with a declared operator. Transition: claim becomes an event in the world.
4. Telemetry capture. The exercise waits for the alert path the defender actually has. Transition: event becomes signal only if the pipeline and rule chain deliver.
5. Verdict. Detected, detected-late, or missed. Transition: signal becomes a finding with an owner.
6. Calibration. The step re-runs after remediation with the same hash. Transition: verdict becomes a regression test, the only part that compounds.

## Actor tiers: the same technique, three rehearsals

Script kiddie: runs public tools with default settings, trips the signatures the vendor shipped, and generates exactly the telemetry your validated mappings catch.

Organized intrusion set: public tools but repacked -- new hashes, renamed exports, modified sleep chains. The technique is identical; the artifacts your mappings key on are different. The defense that survives keys on technique semantics (a sensitive handle to lsass.exe, regardless of caller), and rehearsing it means re-running validated steps with artifacts mutated -- almost no program does, because it invalidates last quarter's scorecard.

Advanced actor: the tier your program cannot honestly rehearse, because their tradecraft is defined by the absence of public artifacts. What emulation can rehearse is the behavior envelope: the host-state transitions any variant must cause -- a sensitive handle to LSASS, credential material leaving a host, a new scheduled task persisting. Defenders who model transitions see something here; defenders who model hashes see nothing.

## Detection engineering artifact: scoring rule with a built-in honesty check

The artifact that improved my exercises most is a scoring query that refuses credit when the telemetry chain is broken. In Splunk:

```spl
index=edr EventCode=10 TargetImage="*\\lsass.exe"
| lookup agent_health host OUTPUT agent_status, last_checkin
| where agent_status="healthy" AND last_checkin > relative_time(now(), "-5m")
| stats count by host, GrantedAccess
| where GrantedAccess IN ("0x1010","0x143a","0x1fffff")
```

False-positive budget: legitimate LSASS handle requests come from EDR sensors, AV, and backup agents -- on a 2,000-host estate, 30 to 80 events per day, all from named binaries you allowlist once by path. What survives is near-zero, and every survivor is either credential access or an unregistered agent.

## What I would hunt next

Precondition coverage: I would hunt the steps that silently skip when their precondition fails -- runners log the skip, nobody alerts on the skip rate, and a rising skip rate is a detection stack dying in slow motion. Emulation of the defender: I would hunt the analyst path, alert to triage decision, because that human latency dominates real MTTD and no technique mapping measures it. And negative-space emulation: rehearse the techniques the SIEM cannot see at all -- log source absent, agent unsupported --.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

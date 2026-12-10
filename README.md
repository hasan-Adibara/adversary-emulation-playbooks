# An adversary emulation playbook that cannot be run twice by two different people is a war story with formatting

Reproducibility is the entire value of emulation: an attack that happened once proves nothing, but an attack that can be re-run makes its telemetry predictable and lets you hold a defender to a specific answer about whether they saw it. The industry treats emulation as theater for attack demonstrations. I treat it as the only honest instrument for measuring whether a detection program works, because a pentest report proves a vulnerability once, while a playbook proves a detection either every time or never. That distinction has a hard engineering edge: reproducibility means preconditions, commands, expected outputs, expected telemetry, and cleanup -- stated precisely enough that the second run tests the environment, not the operator's memory. This repo holds the playbooks I run against telecom-scale estates, and what follows is the reasoning that shaped them.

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
```
cmd: GetUserSPNs.py corp.local/rjones:'<test-pass>' -request -outputfile roast.kirbi
expect: Kirbi file contains TGS with etype 23 for one listed SPN
telemetry: Security 4769, service name = listed SPN, encryption 0x17
detection_validate: sigma rule "kerberoast_rc4_activity" fires
```
  - id: 2
```
cmd: hashcat -m 13100 roast.hash <wordlist> -r rules/dive.rule
expect: one weak service credential recovered
telemetry: none (offline) -- document explicitly
```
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

Detection programs validated technique-by-technique systematically overestimate themselves, because they validated in the easiest possible context. Chains produce the realistic context that changes detection behavior, and the playbook format -- objective, preconditions, validation points -- is what makes chains safe to run in production estates.

## Cleanup and repeatability are detection problems too

Cleanup is a named step because it is the one everyone forgets, and forgotten artifacts corrupt the next exercise: a persistence key left from last quarter's emulation makes this quarter's defender chase a ghost or, worse, learn to ignore that registry location entirely. I verify cleanup with the same rigor as execution -- enumerate what was created, verify removal, record both lists. The deeper point: emulations train defenders in pattern, and a stale artifact trains your SOC to disbelieve true positives. And repeatability is the feature that compounds: run the same chain this quarter and last quarter, and the delta is your detection program's actual progress report -- new detections firing, old ones broken by an agent upgrade, telemetry that silently disappeared. Security programs measure themselves in tool purchases; emulation measures them in what actually got seen. Those two numbers diverge every time, and only one is real.

If your attack chain cannot be run twice and produce the same argument, you have not built a playbook -- you have built a demo, and demos are for selling, not for defending.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

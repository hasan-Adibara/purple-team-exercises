# A purple team exercise exists to answer one question with evidence: does this detection work, and can you prove it

Everything else -- the ATT&CK mapping, the tooling, the war-room energy -- is scaffolding around that question. I have spent years running these exercises against SOC teams, and the pattern that kills programs is binary thinking: detected or not, pass or fail, red wins or blue wins. Real exercises produce a disposition with obligations attached, and the organizations that adopt that framing stop arguing about whether purple teaming works and start arguing about backlog priority, which is the only argument worth having. This library is built around three mechanisms that force that outcome: the two-variant rule, a four-state outcome taxonomy, and evidence checks that audit the pipeline before anyone audits the analyst.

## The two-variant rule

Every exercise runs the technique two ways: as the tool produces it, and as a careful human would. The tool variant is easy -- run the injection framework, the C2 profile, the credential-dumping binary. The human variant changes the mechanism while keeping the technique: a different injection flavor, a different LOLBin chain, a different callback cadence. The reason the rule exists is that half the false confidence in the industry comes from testing only what tools emit. Tools fingerprint themselves -- default intervals, default user agents, default memory patterns -- and a SOC that tunes against those fingerprints is defended against a specific product, not against a technique. A concrete pair I run for credential access:

```
# variant A -- tool-shaped: known dumper binary on disk, obvious name
mimikatz.exe "privilege::debug" "sekurlsa::logonpasswords" exit
# expected: EDR block on signature, Sysmon EID 10 to lsass.exe anyway

# variant B -- behavior-identical, tool-anonymous: stock Windows binary path
rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump <lsass_pid> C:\Temp\report.dmp full
# expected: no signature hit, but Sysmon EID 10 GrantedAccess 0x1010
#          + file create EID 11 *.dmp under C:\Temp
```

When variant B sails through a SOC that blocked variant A, the exercise has located the difference between a tool detection and a technique detection, and that difference is where real adversaries live. The payoff compounds a few sessions in: analysts who have seen the same technique arrive through two mechanisms stop writing detections against the mechanism and start writing them against the behavior -- the handle access pattern, the process lineage, the telemetry shape that survives variant changes. That mental shift is the actual educational output of purple teaming, and it cannot be taught by lecture; it has to be watched happening to your own rule.

## The outcome taxonomy replaces the scoreboard

Most exercises end with a score. Mine end with one of four dispositions, and each carries an obligation. **Detected and alertable**: done -- record it as a defensive win, and re-test after the next agent or SIEM upgrade. **Detectable but not alertable**: the telemetry exists and shows the behavior, but nothing alerts; this is a tuning backlog item with an owner and a date, not a discussion. **Data gap**: the log source is not even collected; this is a visibility project, not a tuning project, and assigning it to the detection team is how it dies. **Not detectable with current telemetry**: an accepted risk, documented as such, because an explicit acceptance is defensible and an unexamined gap is not.

The taxonomy's effect is political, and that is deliberate -- it removes the binary that lets one side claim victory and replaces it with work products that have owners. Exercises that produce scores produce resentment; exercises that produce dispositions produce tickets. The disposition record itself is a fixed template, because a free-form conclusion cannot be trended across quarters:

```
# disposition record -- session 2026-11-19, technique T1558.003
variant:   tool (GetUserSPNs.py) + human (volume-spread Rubeus variant)
evidence:  4769 events present in SIEM for both variants (checked)
detection: tool variant -> no alert; human variant -> no alert
status:    DETECTABLE-BUT-NOT-ALERTABLE
owner:     @siem-eng, due 2026-12-05 (rule: 4769 volume per source)
retest:    scheduled session 2026-12-10, same two variants
```

Two fields in that record carry the program's long-term value: `owner` with a date, because an unowned disposition is a note, not a work item, and `retest`, because a detection fix that is never re-run against the same two variants is a fix that exists only in the backlog's imagination. A quarter of these records is the purple program's actual report -- not the exercise count, but the delta between first and last retest.

## Evidence checks audit the pipeline, not the analyst

Every exercise states its evidence check before execution: the log source, the event fields, the expected values. When the check fails, the first question is never "why did the analyst miss it" but "did the event land at all." A detection that was never receiving data produces zero alerts and zero errors, which is the most dangerous failure mode in detection engineering because it looks like a quiet environment. I have watched teams spend weeks tuning rules against log sources that were silently broken by an agent upgrade months earlier. The evidence check is a deliberately boring table, and it is the single most valuable artifact of every session:

| Technique step | Expected event | Channel | Field carrying signal | Seen in SIEM? |
|---|---|---|---|---|
| LSASS access | Sysmon EID 10 | Microsoft-Windows-Sysmon/Operational | GrantedAccess 0x1010, TargetImage lsass.exe | yes/no |
| Scriptblock exec | EID 4104 | Microsoft-Windows-PowerShell/Operational | ScriptBlockText fragment | yes/no |
| Task creation | EID 4698 | Security | Task Name, Creator | yes/no |
| Kerberoast TGS | EID 4769 | Security | ServiceName, TicketEncryptionType 0x17 | yes/no |

Purple teaming is as much a test of your telemetry pipeline as of your detection logic, and the pipeline fails silently in ways only an exercise can reveal. The anecdote I give every new client: in one engagement the kerberoast row sat at "no" for two sessions while the SOC insisted the event was configured -- the SIEM's forwarder was dropping the Security channel for one subnet of DCs, a misconfiguration nobody had noticed because nothing ever fired. The exercise found it in twenty minutes. That is the pitch for the whole practice in one story.

## Tune the family, not the sample

The exercise tracks here run one technique family across many variants -- process injection across its common flavors, credential access across dumpers, persistence across registry and scheduled-task mechanisms -- and compare what each variant produces. This is how a team learns which data sources actually carry signal for the family and which variants their rules are blind to. The alternative, one sample per session, teaches one fingerprint per session and produces confidence that evaporates at the first adversary who compiled their own tooling. The attacker economics underneath: an adversary recompiles for free, so any defense keyed to build-specific artifacts is priced at zero to defeat. Family-level validation is the only kind that survives those economics, and it also tells you where to spend engineering effort -- a family whose signal survives every variant is one good rule; a family whose signal dies with the variant needs a data-source investment, not another rule.

## Cadence beats intensity

A purple program that runs one intense week per year produces a report and decays. A program that runs two techniques a week, forever, compounds -- detection changes get re-validated quarterly, backlog items get closed between sessions, and the red and blue teams stop being two audiences and become one workflow. Decay is not dramatic; it arrives as an agent upgrade, a log source rename, a reworked forwarder, and one morning nothing fires. I would trade a month-long annual engagement for a standing weekly cadence without hesitation, because detection is not a state: it is a property that decays as infrastructure changes, and only cadence matches that decay rate.

The compounding is not only technical. Weekly cadence changes who shows up -- the SOC's strongest analysts start attending voluntarily because the sessions are where the environment's real behavior gets discussed, and the red operators start learning the defensive stack well enough to make each session harder than the last. That convergence is the actual product, and a program measured in exercise count misses it entirely while a program measured in closed disposition tickets catches it every quarter.

If your purple exercise ends with a score, you ran a contest. If it ends with dispositions that have owners and dates, you ran a detection program.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

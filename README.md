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

## The decay clock: why cadence is the only schedule that works

Here is the model that decides program structure, and it explains why the annual intensive fails: call it the decay clock. Every detection in an estate is running against a clock that starts the moment it is validated -- and the clock is not set by the detection, it is set by the environment around it. An agent upgrade can break a channel overnight. A SIEM parser change can silently empty a field a rule depends on. A forwarder reconfiguration, an OU reorganization, a Windows build rollout, even a log source renamed by a vendor -- each resets clocks you do not own, and none of them announces themselves. Run the arithmetic on a realistic estate: an organization touching its endpoint agent, SIEM, and forwarder stack a combined dozen times a year has one environment-changing event a month -- each potentially breaking an unknown fraction of validated detections. A purple program that validates once is making a statement about one moment; a program that re-tests quarterly is betting the clock's damage per quarter is small enough to catch before it matters. The bet is sound because most breakage is silent until exercised: the retest is not quality control on the rule -- it is the only instrument in the building that can hear the clock. This is why I hold the cadence position absolutely: two techniques per week, forever, beats an intense annual week -- cadence samples the decay clock at a rate that catches breakage within a quarter, while the annual event lets damage accumulate for eleven months.

## Evidence checks audit the pipeline, not the analyst

Every exercise states its evidence check before execution: the log source, the event fields, the expected values. When the check fails, the first question is never "why did the analyst miss it" but "did the event land at all." A detection that was never receiving data produces zero alerts and zero errors, which is the most dangerous failure mode in detection engineering because it looks like a quiet environment. I have watched teams spend weeks tuning rules against log sources that were silently broken by an agent upgrade months earlier. The evidence check is a deliberately boring table, and it is the single most valuable artifact of every session:

| Technique step | Expected event | Channel | Field carrying signal | Seen in SIEM? |
|---|---|---|---|---|
| LSASS access | Sysmon EID 10 | Microsoft-Windows-Sysmon/Operational | GrantedAccess 0x1010, TargetImage lsass.exe | yes/no |
| Scriptblock exec | EID 4104 | Microsoft-Windows-PowerShell/Operational | ScriptBlockText fragment | yes/no |
| Task creation | EID 4698 | Security | Task Name, Creator | yes/no |
| Kerberoast TGS | EID 4769 | Security | ServiceName, TicketEncryptionType 0x17 | yes/no |

Purple teaming is as much a test of your telemetry pipeline as of your detection logic, and the pipeline fails silently in ways only an exercise can reveal. The anecdote I give every new client: in one engagement the kerberoast row sat at "no" for two sessions while the SOC insisted the event was configured -- the SIEM's forwarder was dropping the Security channel for one subnet of DCs, a misconfiguration nobody had noticed because nothing ever fired. The exercise found it in twenty minutes. That is the pitch for the whole practice in one story.

## The operator decision path: forks that decide what the session produces

Fork one, starting a program: begin with the techniques your EDR marketing deck covers, or the ones your threat model says matter? The tempting option is the covered list -- sessions pass, morale stays high, the first quarter reads green. Wrong turn: validating what the vendor already validates teaches nothing and spends credibility; the first sessions should target your sector's real threat model, where the honest answers are dispositions with work attached, which is what the program is for. Fork two, mid-session, the rule fails and the analyst is in the room: the tempting move is to debug live with everyone watching -- rewrite the rule in the session until it fires. Wrong turn: a rule tuned interactively against a single replayed execution is overfit to that event, and the session's result becomes "we fixed it" when what happened is "we memorized one sample." The right move is to record the disposition, close the session on time, and let the tuning happen against the family, with a retest scheduled -- the discipline costs two weeks and buys a rule that survives its second contact with reality. Fork three, the political one that ends programs: the session finds a data gap and the room wants to assign it to the detection team because they are present and the platform team is not. Wrong turn -- a data gap assigned to the team that cannot fix it is a disposition still open next year, and open dispositions with no owner are how purple programs acquire the smell of finger-pointing. The taxonomy assigns data gaps to visibility projects deliberately; honoring that is the difference between a program and a ritual. The common thread: the exercise converts findings into correctly-owned work, and every shortcut that makes the session more comfortable makes that conversion worse.

## Tune the family, not the sample

The exercise tracks here run one technique family across many variants -- process injection across its common flavors, credential access across dumpers, persistence across registry and scheduled-task mechanisms -- and compare what each variant produces. This is how a team learns which data sources actually carry signal for the family and which variants their rules are blind to. The alternative, one sample per session, teaches one fingerprint per session and produces confidence that evaporates at the first adversary who compiled their own tooling. The attacker economics underneath: an adversary recompiles for free, so any defense keyed to build-specific artifacts is priced at zero to defeat. Family-level validation is the only kind that survives those economics, and it also tells you where to spend engineering effort -- a family whose signal survives every variant is one good rule; a family whose signal dies with the variant needs a data-source investment, not another rule.

## Cadence beats intensity

A purple program that runs one intense week per year produces a report and decays. A program that runs two techniques a week, forever, compounds -- detection changes get re-validated quarterly, backlog items get closed between sessions, and the red and blue teams stop being two audiences and become one workflow. Decay is not dramatic; it arrives as an agent upgrade, a log source rename, a reworked forwarder, and one morning nothing fires. I would trade a month-long annual engagement for a standing weekly cadence without hesitation, because detection is not a state: it is a property that decays as infrastructure changes, and only cadence matches that decay rate. Price both formats honestly and the choice stops being close: two techniques a week is roughly a hundred validated technique-chains a year at about two hours of combined red-and-blue time per session -- call it 200 staff-hours. An annual intensive of the same total hours delivers all its validation against a single environment snapshot and produces a report that is stale the day the next agent upgrade ships. Same budget, one format feeds the decay clock and the other ignores it.

The compounding is not only technical. Weekly cadence changes who shows up -- the SOC's strongest analysts start attending voluntarily because the sessions are where the environment's real behavior gets discussed, and the red operators start learning the defensive stack well enough to make each session harder than the last. That convergence is the actual product, and a program measured in exercise count misses it entirely while a program measured in closed disposition tickets catches it every quarter.

## Failure modes: how purple sessions lie

Each part of the format has a lying mode, and the wrong response poisons the next quarter. The session passes everything: two causes -- the detections work, or the exercise replayed last quarter's exact samples against rules tuned on those samples, self-confirmation with a calendar invite. The recovery is variant rotation: new mechanisms, new binaries, new contexts every quarter, because a passing session with unchanged variants carries no information. The evidence check fails and the room treats it as a detection failure: the pipeline-first discipline exists for this -- verify the event exists on the endpoint, then in transit, then in the SIEM, and only then audit the rule; the wrong recovery is a tuning sprint against a data stream that never arrived. A rule is fixed during the session and "passes": overfit to one replayed execution; the honest fix is a scheduled retest against the family, and the wrong recovery is marking the disposition closed in the room. Dispositions close on paper but the retest never happens: this is the quiet death of the program, because the backlog shows green while the estate has drifted; the recovery is making the retest a standing calendar item that belongs to the program, not to anyone's goodwill. And the failure that ends trust: a cleanup artifact from last month's session triggers a real SOC incident this month, and the red team's first instinct is embarrassment-driven silence. The right recovery is immediate disclosure through the engagement manager, because a purple program's entire currency is that the blue team believes the red team's artifacts are labeled -- and one unlabeled artifact that the SOC chases for a day costs more trust than a year of sessions earned. Every failure above is recoverable with a procedure; each becomes a program-killer when the recovery is improvised.

If your purple exercise ends with a score, you ran a contest. If it ends with dispositions that have owners and dates, you ran a detection program.

## The dialectic: the strongest purple program is adversarial validation -- and the adversary it lacks is time

A purple exercise proves a detection works today, on the sample used, in the environment tested. The adversary the program cannot hire is time: detections decay, libraries update, rules get excluded during an incident and never restored. So the honest purple program is not an event but a ledger -- every validated technique carries a validation date, and the ledger's age distribution is the program's real report card. The counter-argument says full adversarial validation (re-testing everything continuously) costs more than the decays it catches. Does it? The arithmetic depends on the cost asymmetry: a stale detection that fails during a real intrusion costs an incident response, and re-testing one technique costs an hour. Only a portfolio view -- prioritized by technique's intrusion-real frequency and its detection's decay rate -- makes the budget work. The dialectic's edge: the program must also validate the validator. An exercise that passes because the purple team ran the exact command the rule was tuned on is self-confirmation, so every validation round needs at least one variant the rule author never saw.

## End-to-end trace: one technique through the session, from execution to closed ticket

Watch one credential-dumping technique move through the full loop. (1) Selection -- the technique enters the session plan because its last validation date crossed the decay threshold, not because it is famous. (2) Variant design -- the red side picks the primary implementation plus two variants: one native-tool, one with a randomized artifact name; the variants exist because the detection may be tuned to the sample, not the behavior. (3) Execution -- each variant runs in the agreed staging window with ticket-linked authorization, and the console output is captured unmodified. (4) Observation -- the blue side works only from telemetry, marking which variants alerted, which enriched an existing case, and which were invisible; nobody tells them what ran until their answers are logged. (5) Triage -- each outcome gets its taxonomy value: detected, detected-after-delay, enriched, missed; "detected" without a ticket link is reclassified as missed. (6) Engineering -- every non-detection becomes a rule change with an owner and a date, and the rule change is itself re-tested with the same variants before closing. (7) Ledger -- the technique's validation date resets only for the variants that now detect; the untested variant leaves the date partially stale, and the ledger shows that honestly. Eight artifacts for one technique; multiply by the portfolio and the session's cost explains itself.

## Actor tiers on the same weakness

A commodity operator runs the public tool at defaults, and detecting that implementation once protects you fully -- their variants do not exist. A competent intrusion set changes two strings and a timing pattern, which defeats sample-tuned rules but not behavior-volume analytics; the purple session's variant discipline is what tells you which kind of rule you own. A funded adversary assumes your public tooling detections are perfect and enters through a path the technique catalog does not model -- which is why the ledger's "technique not selected" rows matter as much as the validated ones: they are the honest map of what your detection estate has never faced.

## Detection artifact: the retest-coverage drift rule

```text
# detection_rule: retest coverage drift
# intent: make detection decay visible before an intrusion finds it
DATA:      detection ledger: technique_id, rule_ids, last_validated, variants
WINDOW:    quarterly
ALERT-A:   technique validated > 180d ago AND intrusion-top-50 member -> P2
           (schedule retest; do not trust the green checkmark)
ALERT-B:   rule last modified after its last validation date -> P1
           (untested change; validate or roll back)
ALERT-C:   technique with zero validation history but active rule -> P3
           (inherited rule; the coverage claim is unverified)
REPORT:    drift % = stale top-50 / top-50, trended in the purple program KPI
GATE:      no "validated" status without a variant list attached
```

Alert-B catches the most common real failure: a rule edit shipped between exercises and nobody re-ran the variants.

## What I would hunt next

Two extensions. First: decay-rate measurement per rule family -- if sysmon schema changes or SIEM version upgrades predictably break certain rule types, the decay rate becomes schedulable rather than discovered, and one year of ledger data would estimate it. Second: adversary-graded variant generation -- using ATT&CK's data-source model to derive which implementation variants a behavior rule should survive, then auto-generating the variant matrix, would remove the weakest link in the loop (human imagination for what "different" looks like). Both are ledger-data problems first and engineering problems second, which is the argument for keeping the ledger structured from day one.

## Proof of concept

v5-poc/purple-team-exercises-poc.py replays tagged telemetry (positive, negative, benign) against a rule and enforces the triple verdict a purple exercise exists to produce. The matcher:

```python
def matches(event, selection):
    for key, cond in selection.items():
        if key not in event:
            return False
        op, value = cond
        ev = event[key]
        if op == "contains" and value not in ev:
            return False
        if op == "equals" and ev != value:
            return False
    return True
```

Expected output: `[case ]` lines per fixture (FIRED/silent, PASS/FAIL), and a `[summary]` with pass count, noise count, and `DEPLOYABLE` or `NOT DEPLOYABLE`. The fixture includes a benign process the rule wrongly fires on, so the run ends NOT DEPLOYABLE -- the honest result.

## The lab

v5-lab/purple-team-exercises-lab.yml runs the harness over a rule fixture and a three-case jsonl log. One command; add a case per new technique and rerun.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

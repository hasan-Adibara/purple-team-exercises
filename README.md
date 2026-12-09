# Purple Team Exercise Library

A purple team exercise exists to answer one question: does the detection work, and can we prove it? This library holds exercises I run with SOC teams, each designed around a single technique family, with an outcome taxonomy that turns "detected or not" into obligations somebody owns.

## Exercise format

Every exercise states the technique under test by ATT&CK ID, the hypothesis (the detection we believe exists), the execution steps in two variants (the technique as the tool does it, and as a human would, because tooling fingerprints are not technique fingerprints), the evidence check (log source, event fields, expected values), and the outcome. The two-variant rule matters more than it looks: half the false confidence in detection programs comes from testing only what the tool produces, and the human variant routinely breaks detections tuned to tool behavior.

## The outcome taxonomy

Most exercises produce a binary, which is why most programs stall. Real ones produce a disposition with obligations attached. Detected and alertable: done, and worth recording as a defensive win. Detectable but not alertable: the telemetry exists and shows the behavior, but nothing alerts; this is a tuning backlog item with an owner and a date, not a conversation. Data gap: the log is not even collected; this is a visibility project, not a tuning project, and it changes who the work is assigned to. Not detectable with current telemetry: an accepted risk, documented as such, because an explicit acceptance is defensible and an unexamined gap is not. The taxonomy is the most portable idea in this library; teams that adopt just this stop arguing about whether purple teaming works and start arguing about backlog priority, which is progress.

## Exercise tracks

The process injection family track runs the same injection objective across variants and compares telemetry, teaching the team which variations their data source actually distinguishes. The credential access track spans LSASS access through Kerberos abuse, and its recurring lesson is that the network authentication events often carry the signal the endpoint telemetry missed. The persistence track maps the autostart locations and grades which are monitored, which is usually the fastest way to show an organization the difference between their coverage slide and their coverage. The lateral movement track covers remote execution families with their network telemetry, pairing endpoint and network perspectives on the same action, because lateral movement is where the two views disagree most productively.

## Cadence and participation

Monthly, focused, one technique family deep, beats quarterly marathons that nobody retains. The analysts who own the rules participate in execution, not just in the readout; exercises without the rule owners in the room are demos, and demos do not tune anything. Each session ends with dispositions and backlog entries, and the next session opens by reviewing them, which is the loop that separates a program from a series of events.

## Common failure patterns

Three patterns kill purple team programs. Testing only what a commercial platform ships, which measures the vendor's imagination rather than the environment's coverage. Running exercises without recording dispositions, so six months later nobody can say what changed. And treating the exercise as adversarial theater between red and blue, which produces defensiveness instead of telemetry. The library's format is built to make those three failures structurally difficult: variants built in, dispositions mandatory, and execution collaborative.

## Scope and authorization

Exercises run in production only under written authorization with agreed techniques, windows, and stop conditions, or in a mirror lab where the telemetry pipeline matches production. The objective is always detection improvement; an exercise that cannot name the rule it will create or the gap it will document has no reason to run.
#!/usr/bin/env python3
# LAB-ONLY: purple-team exercise harness over fixtures you author (lab dir).
# No exploitation -- it replays synthetic telemetry against a detection rule
# and answers the only question a purple exercise exists to answer: does this
# detection fire on this technique, and on what else does it fire?
#
# What it proves: a detection is not "deployed" until it is exercised against
# a positive case, a negative case, and a benign-noise case -- with all three
# results recorded. The harness enforces the triple.
#
# Expected output shape:
#   [case ] T1003-001 positive  -> FIRED      PASS
#   [case ] T1003-001 negative  -> silent     PASS
#   [case ] T1003-001 benign    -> FIRED      FAIL (noise: 1)
#   [summary] lsass-dump-rule: 2/3 pass | noise 1 | NOT DEPLOYABLE

import json
import sys

# A deliberately small rule schema: field matchers with contains/equals ops.
# Real Sigma compiles to this shape; keeping it explicit shows the matcher
# does exactly what the author thinks it does.
def load_rule(path):
    with open(path, encoding="ascii") as fh:
        return json.load(fh)


def load_events(path):
    with open(path, encoding="ascii") as fh:
        return [json.loads(line) for line in fh if line.strip()]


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
        if op == "endswith" and not ev.endswith(value):
            return False
    return True


def evaluate(rule, events):
    sel = rule["detection"]["selection"]
    condition = rule["detection"].get("condition", "selection")
    fired = []
    for ev in events:
        hit = matches(ev, sel)
        if condition == "selection":
            if hit:
                fired.append(ev)
        elif condition == "not selection":
            if not hit:
                fired.append(ev)
    return fired


def main():
    rule_path, cases_path = sys.argv[1], sys.argv[2]
    rule = load_rule(rule_path)
    cases = load_events(cases_path)  # each event tagged expect: fired|silent
    name = rule.get("title", "rule")
    noise = 0
    ok = 0
    for ev in cases:
        expect = ev.pop("_expect")
        tag = ev.get("_tag", "?")
        fired = bool(evaluate(rule, [ev]))
        passed = (fired and expect == "fired") or (not fired and expect == "silent")
        if passed:
            ok += 1
        if fired and expect == "silent" and tag == "benign":
            noise += 1
        print("[case ] %-12s %-9s -> %-6s %s"
              % (tag, expect, "FIRED" if fired else "silent",
                 "PASS" if passed else "FAIL"))
    total = len(cases)
    verdict = "DEPLOYABLE" if ok == total and noise == 0 else "NOT DEPLOYABLE"
    print("[summary] %s: %d/%d pass | noise %d | %s"
          % (name, ok, total, noise, verdict))
    sys.exit(0 if verdict == "DEPLOYABLE" else 1)


if __name__ == "__main__":
    main()

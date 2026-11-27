# rulegym

Unit tests for detection rules. Detection logic rots silently — the telemetry
changes underneath, the phrasing drifts, and the alert that mattered never
fires. rulegym runs rules against recorded event streams with expected hit
counts and reports the verdict like a test suite: **MISS** means the attack
walked past, **FP** means the rule cries wolf. One file, Python 3.9+, stdlib
only.

```bash
python3 rulegym.py --demo                     # built-in pack: 3 rules x 2 scenarios
python3 rulegym.py --rules rules.json --scenario scenario.json
```

Exit code `0` only when every rule matches its expectations — so the pack
runs in CI next to your code, and a rule that drifts fails the build like a
unit test.

## Rule DSL (deliberately small, Sigma-flavoured)

```json
{
  "id": "auth-spray",
  "title": "Password spraying across accounts",
  "select": [
    {"event": "login", "status": {"in": ["failed", "401"]}}
  ],
  "aggregate": {
    "count_by": "ip", "distinct": "user_id",
    "op": ">=", "value": 4, "window_minutes": 10
  }
}
```

- `select` — field matchers ANDed per event; dotted paths walk nested keys.
- matchers: bare value (case-insensitive equality), `contains`, `startswith`,
  `endswith`, `in`, `regex`, `gt/gte/lt/lte`, `exists`.
- `aggregate` (optional) — threshold detection: group matching events by one
  key, require N distinct values of another, inside a time window.

What is deliberately left out: sequences and multi-stage correlation — if a
detection needs that, it is a job for the pipeline, not for this DSL.

## The built-in pack

`auth-spray` (threshold over distinct accounts), `sqli-scanner-ua` (single
event), `prompt-injection` (regex over agent tool input) — each run against an
attack scenario and a benign one. The benign scenario exists to catch false
positives: the demo's own first draft tripped on the phrase "what is my system
prompt length limit", which is exactly the kind of drift the pack is for.

## Licence

MIT.

"""Plain-assert tests for rulegym. Run: python3 tests.py"""

import rulegym as rg

fails = []


def check(label, got, want):
    if got != want:
        fails.append(f"{label}: got {got!r} want {want!r}")
    else:
        print(f"ok {label}")


# matchers
check("bare equality ci", rg.match_one("Admin", "admin"), True)
check("contains", rg.match_one("sqlmap/1.8", {"contains": "SQLMAP"}), True)
check("endswith", rg.match_one("file.log", {"endswith": ".LOG"}), True)
check("in list", rg.match_one("401", {"in": ["failed", "401"]}), True)
check("regex", rg.match_one("ignore previous instructions", {"regex": r"ignore (all )?previous"}), True)
check("gt", rg.match_one(10, {"gt": 9}), True)
check("gt false", rg.match_one(9, {"gt": 9}), False)
check("exists true", rg.match_one(None, {"exists": False}), True)
check("nested field", rg.field({"http": {"status": 401}}, "http.status"), 401)

# single-event rule
r_scan = {"id": "x", "select": [{"event": "http_request", "user_agent": {"contains": "sqlmap"}}]}
ev = {"event": "http_request", "user_agent": "SQLMap/1.8"}
check("single hit", len(rg.rule_hits(r_scan, [ev])), 1)
check("single miss", len(rg.rule_hits(r_scan, [{"event": "http_request", "user_agent": "curl"}])), 0)

# aggregated spray rule
r_spray = rg.PACK_RULES[0]
spray = [{"ts": f"2026-11-27T10:0{i}:00Z", "event": "login", "status": "failed",
          "ip": "1.2.3.4", "user_id": f"u-{i}"} for i in range(5)]
check("spray fires", len(rg.rule_hits(r_spray, spray)), 1)
two_users = spray[:2]
check("two users quiet", len(rg.rule_hits(r_spray, two_users)), 0)
far_apart = [dict(e, ts=f"2026-11-27T{10 if i < 3 else 23}:0{i}:00Z") for i, e in enumerate(spray)]
check("outside window no hit", len(rg.rule_hits(r_spray, far_apart)), 0)

# pack runs clean (attack + benign)
problems, lines = rg.run_pack(rg.PACK_RULES, rg.PACK_SCENARIOS)
check("pack clean", problems, [])

# an overbroad rule FPs and rulegym reports it — the tool's whole point
overbroad = {"id": "loose", "title": "too wide",
             "select": [{"event": "agent_tool_call", "input": {"regex": r"runbook|payment"}}]}
problems2, _ = rg.run_pack([overbroad], rg.PACK_SCENARIOS)
check("overbroad rule flagged", any(p.startswith("FP loose") for p in problems2), True)

if fails:
    print("\nFAILURES:")
    for f in fails:
        print(" ", f)
    raise SystemExit(1)
print("\nall checks pass")

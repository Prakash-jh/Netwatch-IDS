#!/usr/bin/env bash
# =============================================================================
# NetWatch IDS - evidence collector for the IDS VM (run AFTER each test case)
#
#   ./lab/ids_save_evidence.sh TC-02
#
# Saves into docs/test_results/vbox/<case>/:
#   alerts.txt   - every alert row in the database (the "actual result")
#   devices.txt  - the devices table
#   stats.json   - the dashboard numbers (/api/stats) if the IDS is running
#   dashboard.html - the dashboard page as it looks now
#   netwatch.log - the IDS log (alert timing for ST-01)
#   netwatch.db  - a copy of the database
# Run it from the project folder (~/NetWatch_IDS). No sudo needed unless the
# database was created by sudo (then: sudo ./lab/ids_save_evidence.sh TC-02).
# =============================================================================
set -u
CASE=${1:?usage: ./lab/ids_save_evidence.sh TC-02}
cd "$(dirname "$0")/.." || exit 1
OUT="docs/test_results/vbox/$CASE"
mkdir -p "$OUT"
PY=./venv/bin/python

$PY - "$OUT" <<'EOF'
import json, sqlite3, sys, urllib.request
out = sys.argv[1]
conn = sqlite3.connect("data/netwatch.db")
conn.row_factory = sqlite3.Row
with open(f"{out}/alerts.txt", "w") as f:
    rows = conn.execute("SELECT * FROM alerts ORDER BY alert_id").fetchall()
    f.write(f"{len(rows)} alert(s)\n")
    for r in rows:
        f.write(" | ".join(f"{k}={r[k]}" for k in r.keys()) + "\n")
with open(f"{out}/devices.txt", "w") as f:
    for r in conn.execute("SELECT * FROM devices ORDER BY ip_address"):
        f.write(f"{r['ip_address']}  {r['mac_address']}  first seen {r['first_seen']}\n")
for path, name in (("/api/stats", "stats.json"), ("/", "dashboard.html")):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:5000{path}", timeout=3) as resp:
            open(f"{out}/{name}", "wb").write(resp.read())
    except OSError:
        print(f"(dashboard not reachable - {name} not saved)")
print(open(f"{out}/alerts.txt").read())
EOF
cp data/netwatch.db "$OUT/netwatch.db" 2>/dev/null
cp logs/netwatch.log "$OUT/netwatch.log" 2>/dev/null
grep "Alert #" logs/netwatch.log 2>/dev/null | tail -n 5
echo "Evidence saved in $OUT"

"""Reproduce Table 1 using Python 3.8+ and only the standard library.

Call with the local 08_security_test_suite.sql as the sole argument.
This script reads SQL as text. It never connects to or modifies a database.
It verifies inventory only. For the recorded run, see reference 6.
"""
from collections import Counter
from pathlib import Path
import re
import sys
import csv

domains = {
    "3.1 Schema": "Schema",
    "3.2 RBAC": "Role privileges",
    "3.3 RLS": "Row policies",
    "3.4 WORM/Audit": "Audit triggers",
    "3.5 Crypto": "Cryptography",
    "3.6 Views": "Views",
    "3.7 HMAC Chain": "Audit chain",
}

if len(sys.argv) != 2:
    raise SystemExit("Usage: python summarize_tests.py path/to/08_security_test_suite.sql")
sql = Path(sys.argv[1]).read_text(encoding="utf-8-sig")
records = re.findall(
    r"(?mi)^\s*PERFORM\s+pg_temp\.record_test\(\s*'(T\d+)'\s*,\s*'([^']+)'",sql
)
# T12 tests the immutability trigger on a checkpoint. Count it once with
# audit triggers even though the SQL label spans sections 3.4 and 3.7.
records = [(test, "3.4 WORM/Audit" if (test, group) == ("T12", "3.4/3.7 WORM")
            else group) for test, group in records]
ids = Counter(test for test, group in records)
if ids != Counter(f"T{i:02d}" for i in range(1,32)):
    raise SystemExit("The test inventory differs from the case study. Check the source revision.")
if set(domains) != {group for test, group in records}:
    raise SystemExit("The test domains have changed. Check the source revision.")
rows = []
for name, label in domains.items():
    ids_in_group = sorted(test for test, group in records if group == name)
    rows.append([label, len(ids_in_group), " ".join(ids_in_group)])
    print(f"{label:20s} {len(ids_in_group)}  {' '.join(ids_in_group)}")
print("Total",sum(item[1] for item in rows))
with Path(__file__).with_name("table-1.csv").open("w", newline="",encoding="utf-8") as out:
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["Domain","Count","Test IDs"])
    writer.writerows(rows)

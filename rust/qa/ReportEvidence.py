"""Extract only rows for our control file from the portable HTML. No production data."""
import argparse
import base64
import json
import re
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("html", type=Path)
parser.add_argument("test_result", type=Path)
parser.add_argument("output", type=Path)
args = parser.parse_args()
tag = json.loads(args.test_result.read_text(encoding="utf-8-sig"))["file"]
html = args.html.read_text(encoding="utf-8-sig")
columns = ("type", "time", "direction", "sourcePath", "destination", "accessMask",
           "change", "evidence", "recordId", "destinationRecordId")
matches = []
for encoded in re.findall(r'class="log-source"[^>]*>(.*?)</script>', html, re.S):
    for line in base64.b64decode(encoded).decode("utf-8-sig").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if any(tag.casefold() in str(row.get(key, "")).casefold()
               for key in ("path", "sourcePath", "destination")):
            matches.append({key: row[key] for key in columns if row.get(key) is not None})
args.output.write_text(json.dumps(matches, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print("Matched rows:", len(matches), "Transfers:", [r.get("direction") for r in matches if r["type"] == "transfer"])

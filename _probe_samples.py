import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ad_group_add_parser as m

FILES = [
    r"C:\Users\Guy Nahari\AppData\Local\Packages\5319275A.WhatsAppDesktop_cv1g1gvanyjgm\LocalState\sessions\532227DA50777CD22F7861C918EABBC767C46610\transfers\2026-49\events_export10920835129362888179.export.csv",
    r"C:\Users\Guy Nahari\AppData\Local\Packages\5319275A.WhatsAppDesktop_cv1g1gvanyjgm\LocalState\sessions\532227DA50777CD22F7861C918EABBC767C46610\transfers\2026-49\events_export1116538649845466702.export.csv",
    r"C:\Users\Guy Nahari\AppData\Local\Packages\5319275A.WhatsAppDesktop_cv1g1gvanyjgm\LocalState\sessions\532227DA50777CD22F7861C918EABBC767C46610\transfers\2026-49\events_export5395228549187250651.export.csv",
    r"C:\Users\Guy Nahari\AppData\Local\Packages\5319275A.WhatsAppDesktop_cv1g1gvanyjgm\LocalState\sessions\532227DA50777CD22F7861C918EABBC767C46610\transfers\2026-49\events_export9400652848479220620.export.csv",
]

HINTS = (
    "action",
    "event",
    "operation",
    "result",
    "workload",
    "logon",
    "forti",
    "vpn",
    "source_data",
    "account",
    "user",
    "ip",
    "group",
    "member",
    "error",
    "tunnel",
    "devname",
)


def main() -> None:
    for path in FILES:
        print("=" * 80)
        print(Path(path).name)
        with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
            rows = list(csv.DictReader(fh))
        print("rows", len(rows), "cols", len(rows[0]) if rows else 0)
        if not rows:
            continue
        v = m.row_view(rows[0])
        interesting = []
        for k, val in v.items():
            kl = k.lower()
            if any(x in kl for x in HINTS):
                interesting.append((k, str(val)[:120]))
        print("interesting:")
        for k, val in sorted(interesting)[:50]:
            print(f"  {k} = {val}")
        raw = rows[0].get("message", "")
        try:
            msg = json.loads(raw) if raw else {}
            if isinstance(msg, dict):
                print("message top keys:", sorted(msg.keys())[:40])
                sj = msg.get("source_json")
                if isinstance(sj, dict):
                    print("source_json keys:", sorted(sj.keys())[:30])
                sd = msg.get("source_data")
                if isinstance(sd, str):
                    print("source_data sample:", sd[:220])
        except Exception as e:
            print("message parse fail", e)
        res = m.parse_file(path)
        print(
            "PARSE kind=",
            res.kind,
            "n=",
            len(res.records),
            "dupes=",
            res.duplicates,
            "runners=",
            res.runners_up,
        )
        for r in res.records[:2]:
            print(" sample:", r)


if __name__ == "__main__":
    main()

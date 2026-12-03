"""CLI and process entry point."""

from __future__ import annotations

import argparse
import sys

from tablemaker import __version__
from tablemaker.config import ensure_config, get_api_key
from tablemaker.enrichment import enrich_abuseipdb, groq_summarize
from tablemaker.export import to_tsv, write_csv
from tablemaker.helpers import notify_error
from tablemaker.logutil import get_logger
from tablemaker.parsers import TABLE_TYPES, parse_file


def main(argv: list[str] | None = None) -> None:
    ensure_config()
    get_logger()
    ap = argparse.ArgumentParser(
        description=f"Turn Rapid7 CSV exports into report tables. (v{__version__})"
    )
    ap.add_argument("input", nargs="?", help="CSV export file")
    ap.add_argument("-o", "--output", help="Write result to this CSV (CLI mode, no GUI)")
    ap.add_argument("--abuseipdb", action="store_true", help="Add AbuseIPDB scores (login tables)")
    ap.add_argument("--ai-summary", action="store_true", help="Print a Groq SOC summary to stdout")
    ap.add_argument(
        "--type",
        choices=list(TABLE_TYPES.keys()),
        help="Force a specific table type instead of auto-detect",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = ap.parse_args(argv)

    if args.input and args.output:
        try:
            res = parse_file(args.input, preferred_kind=args.type)
        except OSError as e:
            notify_error("Table Maker", f"Failed to read file:\n{e}")
            sys.exit(1)
        except Exception as e:  # noqa: BLE001
            notify_error("Table Maker", f"Failed to parse file:\n{e}")
            sys.exit(1)

        if not res.kind:
            notify_error(
                "Table Maker",
                "No supported events found.\nSupported: AD group additions, "
                "M365 failed logins, FortiGate VPN failed logins, "
                "SharePoint / OneDrive file activity.",
            )
            sys.exit(2)

        if res.runners_up and not args.type:
            others = ", ".join(f"{k} ({n})" for k, n in res.runners_up)
            if sys.stdout:
                print(
                    f"Note: also matched {others}. "
                    f"Using {res.kind}. Pass --type to override.",
                    file=sys.stderr,
                )

        if args.abuseipdb:
            key = get_api_key("abuseipdb")
            if not key:
                notify_error(
                    "Table Maker",
                    "No AbuseIPDB key: set ABUSEIPDB_API_KEY or config.ini [api_keys] abuseipdb=",
                )
                sys.exit(3)
            try:
                enrich_abuseipdb(res, key)
            except Exception as e:  # noqa: BLE001
                notify_error("Table Maker", f"AbuseIPDB failed:\n{e}")
                sys.exit(4)

        try:
            write_csv(res.headers, res.records, args.output)
        except OSError as e:
            notify_error("Table Maker", f"Failed to write output:\n{e}")
            sys.exit(1)

        if sys.stdout:
            print(f"Type: {res.kind}  ({res.duplicates} duplicates removed)")
            print(to_tsv(res.headers, res.records))
            print(f"\n{len(res.records)} rows written to {args.output}")

        if args.ai_summary:
            key = get_api_key("groq")
            if not key:
                notify_error(
                    "Table Maker",
                    "No Groq key: set GROQ_API_KEY or config.ini [api_keys] groq=",
                )
                sys.exit(5)
            try:
                summary = groq_summarize(res, key)
            except Exception as e:  # noqa: BLE001
                notify_error("Table Maker", f"Groq summary failed:\n{e}")
                sys.exit(6)
            if sys.stdout:
                print("\n--- AI Summary ---\n")
                print(summary)
        return

    from tablemaker.gui import run_gui

    run_gui(args.input)


if __name__ == "__main__":
    main()

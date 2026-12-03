# Table Maker

Turns **Rapid7 InsightIDR** CSV exports into clean tables for SOC reports.

| Detected export | Columns |
| --- | --- |
| AD group additions (4728 / 4732 / 4756) | Time · Added By · Added Member · Group |
| Microsoft 365 failed logins | Time · User · Source IP · Country · Error |
| FortiGate SSL-VPN failed logins | Time · User · Source IP · Country |
| SharePoint / OneDrive file activity | Time · User · Source IP · Operation · File · Site |

Optional: **AbuseIPDB** enrichment and a one-paragraph **Groq** SOC summary.

## Quick start (Windows EXE)

1. Run `build.bat` (needs Python 3.9+).
2. Copy `dist\config.ini` keys (or set `ABUSEIPDB_API_KEY` / `GROQ_API_KEY`).
3. Double-click `TableMaker.exe`, or drag a CSV onto it / onto the open window.

## Dev / CLI

```bash
python -m unittest discover -v
python -m tablemaker input.csv -o out.csv
python -m tablemaker input.csv -o out.csv --type "M365 Failed Logins" --abuseipdb
python -m tablemaker input.csv -o out.csv --ai-summary
```

GUI (no `-o`):

```bash
python -m tablemaker path\to\export.csv
```

## Config (`config.ini`)

See `config.ini.example`. Notable options:

- `[display] timezone` — `UTC` or e.g. `Asia/Jerusalem`
- `[groq] redact = true` — mask emails / IPs / `DOMAIN\user` before LLM upload
- `[abuseipdb] cache_max_entries` — prune disk IP cache

API keys: env vars win over `config.ini`. Log file: `tablemaker.log` next to the app.

## Layout

```
tablemaker/          # package (parsers, enrichment, GUI, CLI)
ad_group_add_parser.py   # PyInstaller / backward-compatible entry
test_parsers.py
build.bat
```

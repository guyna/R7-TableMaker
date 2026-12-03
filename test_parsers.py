"""Parser and helper tests (stdlib unittest)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import ad_group_add_parser as tm
from tablemaker.enrichment.abuseipdb import _prune_cache
from tablemaker.enrichment.groq import redact_sensitive
from tablemaker.export import to_markdown
from tablemaker.helpers import time_header
from tablemaker.parsers import apply_display_timezone


def _csv(rows: list[dict], fieldnames: list[str] | None = None) -> str:
    import csv
    import io

    if not fieldnames:
        fieldnames = list(rows[0].keys())
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fieldnames)
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue()


class TestHelpers(unittest.TestCase):
    def test_cn_from_dn(self):
        self.assertEqual(
            tm.cn_from_dn("CN=Andrey Tenebaum,OU=Users,DC=rvmsys,DC=local"),
            "Andrey Tenebaum",
        )
        self.assertEqual(tm.cn_from_dn("plain"), "plain")

    def test_format_time_epoch_ms(self):
        self.assertEqual(tm.format_time("1796213721913"), "2026-12-02 12:15:21")

    def test_format_time_jerusalem(self):
        # UTC 12:15 → Asia/Jerusalem winter is UTC+2 → 14:15
        self.assertEqual(
            tm.format_time("1796213721913", tz_name="Asia/Jerusalem"),
            "2026-12-02 14:15:21",
        )

    def test_time_header(self):
        self.assertEqual(time_header("UTC"), "Time (UTC)")
        self.assertEqual(time_header("Asia/Jerusalem"), "Time (Asia/Jerusalem)")


class TestAdParserNewSchema(unittest.TestCase):
    def test_eventdata_pascal_case(self):
        msg = {
            "timestamp": "2026-12-02T12:15:21.913Z",
            "action": "MEMBER_ADDED_TO_SECURITY_GROUP",
            "source_user": "pavel-a",
            "group": "duo-offline-3logins",
            "group_domain": "rvmsys",
            "windows_event_code": "4728",
            "source_json": {
                "System": {"EventID": "4728", "EventRecordID": "265165105"},
                "EventData": {
                    "MemberName": "CN=Andrey Tenebaum,OU=Users,DC=rvmsys,DC=local",
                    "SubjectUserName": "pavel-a",
                    "SubjectDomainName": "RVMSYS",
                    "TargetUserName": "Duo-Offline-3Logins",
                    "TargetDomainName": "RVMSYS",
                },
            },
        }
        row = {"timestamp": "1796213721913", "message": json.dumps(msg)}
        rec = tm.parse_ad_group_add(tm.row_view(row))
        self.assertIsNotNone(rec)
        self.assertEqual(rec["Added By"], "RVMSYS\\pavel-a")
        self.assertEqual(rec["Added Member"], "Andrey Tenebaum")
        self.assertEqual(rec["Group"], "RVMSYS\\Duo-Offline-3Logins")

    def test_parse_file_roundtrip(self):
        msg = {
            "timestamp": "2026-12-02T12:15:21.913Z",
            "action": "MEMBER_ADDED_TO_SECURITY_GROUP",
            "windows_event_code": "4728",
            "source_json": {
                "System": {"EventID": "4728", "EventRecordID": "1"},
                "EventData": {
                    "MemberName": "CN=Ofir Aniel,OU=Users,DC=x,DC=local",
                    "SubjectUserName": "admin",
                    "SubjectDomainName": "X",
                    "TargetUserName": "VPN-Users",
                    "TargetDomainName": "X",
                },
            },
        }
        content = _csv([{"timestamp": "1", "message": json.dumps(msg)}])
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "sample.csv"
            path.write_text(content, encoding="utf-8")
            with mock.patch("tablemaker.parsers.get_display_timezone", return_value="UTC"):
                res = tm.parse_file(str(path))
        self.assertEqual(res.kind, "AD Group Additions")
        self.assertEqual(len(res.records), 1)
        self.assertEqual(res.records[0]["Added Member"], "Ofir Aniel")


class TestCliGuards(unittest.TestCase):
    def test_unknown_export_returns_empty_kind(self):
        content = _csv([{"timestamp": "1", "message": "{}"}])
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "empty.csv"
            path.write_text(content, encoding="utf-8")
            res = tm.parse_file(str(path))
        self.assertIsNone(res.kind)
        self.assertEqual(res.records, [])


class TestSharePointAndM365(unittest.TestCase):
    def test_sharepoint_file_downloaded(self):
        msg = {
            "timestamp": "2026-12-02T13:21:32.000Z",
            "source_user": "user@example.com",
            "action": "FileDownloaded",
            "source_json": {
                "Workload": "SharePoint",
                "EventSource": "SharePoint",
                "Operation": "FileDownloaded",
                "UserId": "user@example.com",
                "ClientIP": "1.2.3.4",
                "ObjectId": "https://contoso.sharepoint.com/sites/X/Shared Documents/a.jpg",
                "SiteUrl": "https://contoso.sharepoint.com/sites/X/",
                "ZipFileName": "OneDrive_2026-12-02.zip",
                "Id": "abc-123",
            },
        }
        rec = tm.parse_sharepoint_file(tm.row_view({"message": json.dumps(msg)}))
        self.assertIsNotNone(rec)
        self.assertEqual(rec["Operation"], "FileDownloaded")
        self.assertIn("a.jpg", rec["File"])

    def test_m365_failed_login(self):
        msg = {
            "timestamp": "2026-12-02T12:09:35.000Z",
            "account": "user@example.com",
            "result": "FAILED_BAD_LOGIN",
            "source_ip": "9.9.9.9",
            "geoip_country_code": "CN",
            "source_json": {
                "Workload": "AzureActiveDirectory",
                "Operation": "UserLoginFailed",
                "LogonError": "IdsLocked",
                "ErrorNumber": "50053",
                "UserId": "user@example.com",
                "ClientIP": "9.9.9.9",
                "Id": "id-1",
            },
        }
        rec = tm.parse_m365_failed(tm.row_view({"message": json.dumps(msg)}))
        self.assertIsNotNone(rec)
        self.assertEqual(rec["Country"], "CN")
        self.assertIn("IdsLocked", rec["Error"])

    def test_ai_prompt_is_single_paragraph(self):
        src = Path(tm.groq_summarize.__code__.co_filename).read_text(encoding="utf-8")
        self.assertIn("exactly ONE continuous paragraph", src)
        self.assertNotIn("3–8 bullet points", src)


class TestFortiGate(unittest.TestCase):
    def test_forti_failed_vpn(self):
        line = (
            'date=2026-12-02 time=14:01:02 devname="FG100" '
            'logdesc="SSL VPN login fail" action="ssl-login-fail" '
            'status="failure" user="jdoe" remip="203.0.113.10" srccountry="United States"'
        )
        msg = {
            "timestamp": "2026-12-02T12:01:02.000Z",
            "result": "FAILED",
            "account": "jdoe",
            "source_ip": "203.0.113.10",
            "source_data": line,
            "entry_id": "fg-1",
        }
        rec = tm.parse_forti_failed(tm.row_view({"message": json.dumps(msg)}))
        self.assertIsNotNone(rec)
        self.assertEqual(rec["User"], "jdoe")
        self.assertEqual(rec["Source IP"], "203.0.113.10")
        self.assertIn("United States", rec["Country"])


class TestDedupeAndTimezone(unittest.TestCase):
    def test_dedupe_by_event_id(self):
        msg = {
            "timestamp": "2026-12-02T12:15:21.913Z",
            "action": "MEMBER_ADDED_TO_SECURITY_GROUP",
            "windows_event_code": "4728",
            "source_json": {
                "System": {"EventID": "4728", "EventRecordID": "42"},
                "EventData": {
                    "MemberName": "CN=A,OU=Users,DC=x,DC=local",
                    "SubjectUserName": "admin",
                    "SubjectDomainName": "X",
                    "TargetUserName": "G",
                    "TargetDomainName": "X",
                },
            },
        }
        row = {"timestamp": "1796213721913", "message": json.dumps(msg)}
        content = _csv([row, row])
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "dup.csv"
            path.write_text(content, encoding="utf-8")
            with mock.patch("tablemaker.parsers.get_display_timezone", return_value="UTC"):
                res = tm.parse_file(str(path))
        self.assertEqual(len(res.records), 1)
        self.assertEqual(res.duplicates, 1)

    def test_apply_display_timezone_jerusalem(self):
        result = tm.ParseResult(
            "M365 Failed Logins",
            ["Time (UTC)", "User", "Source IP"],
            [
                {
                    "_time_utc": "2026-12-02 12:15:21",
                    "Time (UTC)": "2026-12-02 12:15:21",
                    "User": "a@b.com",
                    "Source IP": "1.1.1.1",
                }
            ],
        )
        apply_display_timezone(result, "Asia/Jerusalem")
        self.assertEqual(result.headers[0], "Time (Asia/Jerusalem)")
        self.assertEqual(result.records[0]["Time (Asia/Jerusalem)"], "2026-12-02 14:15:21")


class TestEnrichmentHelpers(unittest.TestCase):
    def test_redact_sensitive(self):
        text = "user@contoso.com from 8.8.8.8 as CONTOSO\\alice"
        out = redact_sensitive(text)
        self.assertNotIn("user@contoso.com", out)
        self.assertNotIn("8.8.8.8", out)
        self.assertNotIn("CONTOSO\\alice", out)
        self.assertIn("[EMAIL]", out)
        self.assertIn("[IP]", out)
        self.assertIn("[ACCOUNT]", out)

    def test_prune_cache(self):
        now = 1_000_000.0
        cache = {
            "1.1.1.1": {"score": "10", "ts": now - 10},
            "2.2.2.2": {"score": "20", "ts": now - 100},
            "3.3.3.3": {"score": "30", "ts": now - 999999},  # expired if max_age small
        }
        pruned = _prune_cache(cache, max_entries=2, max_age=50, now=now)
        self.assertNotIn("3.3.3.3", pruned)
        self.assertEqual(len(pruned), 1)
        self.assertIn("1.1.1.1", pruned)

    def test_to_markdown(self):
        md = to_markdown(["A", "B"], [{"A": "1", "B": "2"}])
        self.assertIn("| A | B |", md)
        self.assertIn("| 1 | 2 |", md)


class TestVersion(unittest.TestCase):
    def test_version_present(self):
        self.assertRegex(tm.__version__, r"^\d+\.\d+\.\d+$")


if __name__ == "__main__":
    unittest.main()

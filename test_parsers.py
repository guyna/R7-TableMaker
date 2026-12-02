"""Lightweight parser smoke tests (stdlib unittest)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import ad_group_add_parser as tm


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
        src = Path(tm.__file__).read_text(encoding="utf-8")
        self.assertIn("exactly ONE continuous paragraph", src)
        self.assertNotIn("3–8 bullet points", src)


if __name__ == "__main__":
    unittest.main()

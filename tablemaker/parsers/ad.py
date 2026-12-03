"""AD security-group member addition events (4728 / 4732 / 4756)."""

from __future__ import annotations

from tablemaker.helpers import cn_from_dn, g, join_domain, time_of

AD_ADD_CODES = {"4728", "4732", "4756"}


def parse_ad_group_add(v: dict):
    # Rapid7 exports vary: legacy eventCode/eventData vs System.EventID/EventData
    code = g(
        v,
        "json.source_json.eventCode",
        "json.windows_event_code",
        "json.source_json.System.EventID",
        "windows_event_code",
    )
    action = g(v, "json.action", "action")
    if code not in AD_ADD_CODES and action != "MEMBER_ADDED_TO_SECURITY_GROUP":
        return None

    member = (
        cn_from_dn(
            g(
                v,
                "json.source_json.EventData.MemberName",
                "json.source_json.eventData.MemberName",
            )
        )
        or g(
            v,
            "json.source_json.EventData.MemberSid",
            "json.source_json.eventData.MemberSid",
        )
        or cn_from_dn(g(v, "json.target_user", "json.target_account", "target_user", "target_account"))
    )
    added_by = join_domain(
        g(
            v,
            "json.source_json.EventData.SubjectDomainName",
            "json.source_json.eventData.SubjectDomainName",
        ),
        g(
            v,
            "json.source_json.EventData.SubjectUserName",
            "json.source_json.eventData.SubjectUserName",
        ),
    ) or g(v, "json.source_user", "json.source_account", "source_user", "source_account")
    group = join_domain(
        g(
            v,
            "json.source_json.EventData.TargetDomainName",
            "json.source_json.eventData.TargetDomainName",
            "json.group_domain",
            "group_domain",
        ),
        g(
            v,
            "json.source_json.EventData.TargetUserName",
            "json.source_json.eventData.TargetUserName",
            "json.group",
            "group",
        ),
    )
    event_id = g(
        v,
        "json.source_json.System.EventRecordID",
        "json.source_json.eventData.EventRecordID",
        "json.entry_id",
        "entry_id",
    )
    t = time_of(v)
    return {
        "_id": event_id or f"{t}|{added_by}|{member}|{group}",
        "_time_utc": t,
        "Time (UTC)": t,
        "Added By": added_by,
        "Added Member": member,
        "Group": group,
    }

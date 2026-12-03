"""CSV / TSV / HTML / Markdown export and Windows HTML clipboard."""

from __future__ import annotations

import csv
import html
import time


def public_headers(headers: list[str]) -> list[str]:
    return [h for h in headers if not h.startswith("_")]


def write_csv(headers, records, path: str):
    # utf-8-sig so Excel shows accented / Hebrew characters correctly
    hs = public_headers(headers)
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, fieldnames=hs, extrasaction="ignore")
        w.writeheader()
        w.writerows(records)


def to_tsv(headers, records) -> str:
    hs = public_headers(headers)
    lines = ["\t".join(hs)]
    lines += ["\t".join(str(r.get(h, "")) for h in hs) for r in records]
    return "\n".join(lines)


def to_markdown(headers, records) -> str:
    hs = public_headers(headers)
    if not hs:
        return ""
    esc = lambda s: str(s).replace("|", "\\|")
    lines = [
        "| " + " | ".join(esc(h) for h in hs) + " |",
        "| " + " | ".join("---" for _ in hs) + " |",
    ]
    for r in records:
        lines.append("| " + " | ".join(esc(r.get(h, "")) for h in hs) + " |")
    return "\n".join(lines)


def to_html_table(headers, records) -> str:
    hs = public_headers(headers)
    cell = "border:1px solid #999;padding:4px 8px;font-family:Calibri,Arial;font-size:11pt;"
    head = "".join(
        f'<th style="{cell}background:#D9E1F2;font-weight:bold;text-align:left;">'
        f"{html.escape(h)}</th>"
        for h in hs
    )
    rows = "".join(
        "<tr>"
        + "".join(f'<td style="{cell}">{html.escape(str(r.get(h, "")))}</td>' for h in hs)
        + "</tr>"
        for r in records
    )
    return (
        '<table style="border-collapse:collapse;">'
        f"<thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table>"
    )


def _build_cf_html(fragment: str) -> bytes:
    """Wrap an HTML fragment in the Windows 'HTML Format' clipboard header."""
    header = (
        "Version:0.9\r\n"
        "StartHTML:{0:010d}\r\n"
        "EndHTML:{1:010d}\r\n"
        "StartFragment:{2:010d}\r\n"
        "EndFragment:{3:010d}\r\n"
    )
    prefix = '<html><head><meta charset="utf-8"></head><body>\r\n<!--StartFragment-->'
    suffix = "<!--EndFragment-->\r\n</body></html>"
    start_html = len(header.format(0, 0, 0, 0).encode("utf-8"))
    start_frag = start_html + len(prefix.encode("utf-8"))
    end_frag = start_frag + len(fragment.encode("utf-8"))
    end_html = end_frag + len(suffix.encode("utf-8"))
    doc = header.format(start_html, end_html, start_frag, end_frag) + prefix + fragment + suffix
    return doc.encode("utf-8")


def copy_html_windows(html_fragment: str, plain_text: str):
    """Put both 'HTML Format' and plain Unicode text on the Windows clipboard."""
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.OpenClipboard.restype = wintypes.BOOL
    user32.EmptyClipboard.restype = wintypes.BOOL
    user32.CloseClipboard.restype = wintypes.BOOL
    user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    user32.SetClipboardData.restype = wintypes.HANDLE
    user32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
    user32.RegisterClipboardFormatW.restype = wintypes.UINT
    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
    kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalLock.restype = wintypes.LPVOID
    kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]

    GMEM_MOVEABLE = 0x0002
    CF_UNICODETEXT = 13
    cf_html = user32.RegisterClipboardFormatW("HTML Format")

    def put(fmt, data: bytes):
        h = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(data))
        if not h:
            raise OSError("GlobalAlloc failed")
        p = kernel32.GlobalLock(h)
        ctypes.memmove(p, data, len(data))
        kernel32.GlobalUnlock(h)
        if not user32.SetClipboardData(fmt, h):
            kernel32.GlobalFree(h)
            raise OSError("SetClipboardData failed")

    for _ in range(10):  # another app may briefly hold the clipboard
        if user32.OpenClipboard(None):
            break
        time.sleep(0.05)
    else:
        raise OSError("Could not open the clipboard")

    try:
        user32.EmptyClipboard()
        put(cf_html, _build_cf_html(html_fragment) + b"\0")
        put(CF_UNICODETEXT, (plain_text + "\0").encode("utf-16-le"))
    finally:
        user32.CloseClipboard()

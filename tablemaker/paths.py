"""Filesystem paths next to the EXE (or the source tree)."""

from __future__ import annotations

import os
import sys


def app_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    # package lives in tablemaker/; config sits at repo / install root
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def config_path() -> str:
    return os.path.join(app_dir(), "config.ini")


def abuse_cache_path() -> str:
    return os.path.join(app_dir(), "abuseipdb_cache.json")


def legacy_key_path() -> str:
    return os.path.join(app_dir(), "abuseipdb_key.txt")


def log_path() -> str:
    return os.path.join(app_dir(), "tablemaker.log")

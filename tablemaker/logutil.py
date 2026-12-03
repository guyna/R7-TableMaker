"""Rotating file logger for Table Maker."""

from __future__ import annotations

import configparser
import logging
import sys
import threading
import traceback
from logging.handlers import RotatingFileHandler
from typing import Any

from tablemaker import __version__
from tablemaker.paths import app_dir, config_path, log_path

_logger: logging.Logger | None = None
_logger_lock = threading.Lock()


def get_logger() -> logging.Logger:
    global _logger
    if _logger is not None:
        return _logger
    with _logger_lock:
        if _logger is not None:
            return _logger
        cfg = configparser.ConfigParser(interpolation=None)
        try:
            cfg.read(config_path(), encoding="utf-8")
        except (OSError, configparser.Error):
            pass
        level_name = (cfg.get("logging", "level", fallback="INFO") or "INFO").upper()
        level = getattr(logging, level_name, logging.INFO)

        logger = logging.getLogger("tablemaker")
        logger.setLevel(level)
        logger.handlers.clear()
        logger.propagate = False
        try:
            handler = RotatingFileHandler(
                log_path(), maxBytes=2_000_000, backupCount=3, encoding="utf-8"
            )
            handler.setFormatter(
                logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
            )
            logger.addHandler(handler)
        except OSError:
            handler = logging.StreamHandler(sys.stderr)
            handler.setFormatter(
                logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
            )
            logger.addHandler(handler)
        _logger = logger
        logger.info("---- Table Maker start v%s ----", __version__)
        logger.info("app_dir=%s frozen=%s", app_dir(), getattr(sys, "frozen", False))
        logger.info("config=%s log=%s", config_path(), log_path())
        return logger


def log(msg: str, *args: Any, level: int = logging.INFO) -> None:
    get_logger().log(level, msg, *args)


def log_exception(msg: str, exc: BaseException | None = None) -> None:
    get_logger().error(
        "%s\n%s",
        msg,
        traceback.format_exc()
        if exc is None
        else "".join(traceback.format_exception(type(exc), exc, exc.__traceback__)),
    )

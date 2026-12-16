"""Filesystem locations for the Signet keystore."""

from __future__ import annotations

import os
from pathlib import Path

DEFAULT_HOME_DIRNAME = ".signet"
ENV_HOME = "SIGNET_HOME"


def default_home() -> Path:
    override = os.environ.get(ENV_HOME)
    if override:
        return Path(override).expanduser()
    return Path.home() / DEFAULT_HOME_DIRNAME

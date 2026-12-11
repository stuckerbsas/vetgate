"""Shared pytest setup.

The cross-file engines cap their lazy work by wall-clock time (vetgate/crossfile.py over_budget, the C# and JS xfile
budgets, the JS per-file FILL_BUDGET_S). A loaded machine makes the same scan slower, so the cap can cut cross-file flows
and a test turns red only under load (6.22). Tests check what the engine finds, not how fast: every budget is lifted
here, so a budget clock left by an earlier test cannot cut a later one either.
"""
import math
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # this checkout, like every test module does

# Subprocess scans read the env at import time.
os.environ.setdefault("VETGATE_XFILE_GRACE", "1e9")
os.environ.setdefault("VETGATE_XFILE_BUDGET", "1e9")

from vetgate import crossfile  # noqa: E402
from vetgate.languages.csharp import xfile as cs_xfile  # noqa: E402
from vetgate.languages.nodejs import xfile as js_xfile  # noqa: E402


@pytest.fixture(autouse=True)
def _no_xfile_time_budget(monkeypatch):
    monkeypatch.setattr(crossfile, "GRACE_S", math.inf)
    monkeypatch.setattr(js_xfile, "BUDGET_FLOOR_S", math.inf)
    monkeypatch.setattr(js_xfile, "FILL_BUDGET_S", math.inf)
    monkeypatch.setattr(cs_xfile, "BUDGET_SECONDS", math.inf)
    # No engine reset here: the C# project index is cached per root on purpose (tests under a shared tmp root would
    # re-walk it on every test). The cross-file tests reset what they need themselves.
    yield

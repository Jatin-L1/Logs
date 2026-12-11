import shutil
from pathlib import Path

import pytest

PROJECT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def isolated_state(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGGUARD_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("LOGGUARD_AI_PROVIDER", "off")
    monkeypatch.delenv("LOGGUARD_WEB_TOKEN", raising=False)


@pytest.fixture
def checkout(tmp_path):
    return shutil.copytree(PROJECT / "examples" / "checkout", tmp_path / "checkout")

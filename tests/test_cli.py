"""CLI contract and version-truth tests for awdit."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import awdit
from awdit.cli import main


def test_version_matches_pyproject():
    pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
    text = pyproject.read_text(encoding="utf-8")
    m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    assert m is not None, "version not found in pyproject.toml"
    assert awdit.__version__ == m.group(1)


def test_cli_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    out = capsys.readouterr().out.strip()
    assert out == f"awdit {awdit.__version__}"


def test_cli_verify_missing_file_returns_2(tmp_path, capsys):
    missing = tmp_path / "does-not-exist.log"
    rc = main(["verify", str(missing)])
    assert rc == 2
    assert "no such log" in capsys.readouterr().err


def test_cli_append_verify_tail_roundtrip(tmp_path, capsys):
    log = tmp_path / "audit.log"

    rc = main(["append", str(log), "deploy", "--field", "service=veil", "--field", "by=david"])
    assert rc == 0
    digest = capsys.readouterr().out.strip()
    assert len(digest) == 64

    rc = main(["verify", str(log), "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["count"] == 1
    assert payload["anchored"] is True
    assert payload["head"] == digest
    assert payload["problems"] == []

    rc = main(["tail", str(log), "-n", "1"])
    assert rc == 0
    rec = json.loads(capsys.readouterr().out.strip())
    assert rec["event"] == "deploy"
    assert rec["data"] == {"service": "veil", "by": "david"}


def test_cli_verify_detects_tampering_and_exits_1(tmp_path, capsys):
    log = tmp_path / "audit.log"
    assert main(["append", str(log), "one"]) == 0
    assert main(["append", str(log), "two"]) == 0
    capsys.readouterr()

    lines = log.read_text(encoding="utf-8").splitlines()
    log.write_text(lines[0] + "\n", encoding="utf-8")

    rc = main(["verify", str(log)])
    assert rc == 1
    out = capsys.readouterr().out
    assert "TRUNCATED" in out
    assert "VERDICT: FAILED" in out


def test_cli_append_rejects_malformed_field(tmp_path, capsys):
    log = tmp_path / "audit.log"
    rc = main(["append", str(log), "bad", "--field", "missing_equals"])
    assert rc == 2
    assert "K=V" in capsys.readouterr().err

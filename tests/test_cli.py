from __future__ import annotations

import json
from pathlib import Path

from ghostpath.cli import main


FIXTURE = Path(__file__).parents[1] / "examples" / "identity-to-storage.json"


def test_cli_emits_candidate_path_json(monkeypatch, capsys) -> None:
    monkeypatch.setattr("sys.argv", [
        "ghostpath", "analyze", "--input", str(FIXTURE),
        "--source", "developer", "--target", "sensitive-storage", "--json",
    ])
    assert main() == 0
    payload = json.loads(capsys.readouterr().out)
    assert len(payload) == 1
    assert payload[0]["nodes"] == [
        "developer", "ci-workflow", "cloud-role", "sensitive-storage"
    ]
    assert payload[0]["status"] == "candidate_path_not_verified_compromise"


def test_cli_reports_invalid_input_without_traceback(monkeypatch, capsys, tmp_path) -> None:
    missing = tmp_path / "missing.json"
    monkeypatch.setattr("sys.argv", [
        "ghostpath", "analyze", "--input", str(missing),
        "--source", "developer", "--target", "sensitive-storage",
    ])
    assert main() == 2
    captured = capsys.readouterr()
    assert "ghostpath: error:" in captured.err
    assert "Traceback" not in captured.err

"""End-to-end CLI integration tests for iam-blast."""

from __future__ import annotations

import json
from pathlib import Path

from iam_blast.cli import main


def test_cli_end_to_end_workflow(tmp_path: Path, capsys) -> None:
    tenant_json = tmp_path / "tenant.json"
    cache_db = tmp_path / "graph.db"
    audit_md = tmp_path / "audit.md"
    audit_json = tmp_path / "audit.json"
    offboard_md = tmp_path / "offboard.md"

    # 1. init-sample
    rc = main(["init-sample", "--out", str(tenant_json)])
    assert rc == 0
    assert tenant_json.exists()
    capsys.readouterr()

    # 2. path (JSON)
    rc = main(
        [
            "path",
            "--input",
            str(tenant_json),
            "--from",
            "bob.ops@contoso-msp.com",
            "--to",
            "Global Administrator",
            "--json",
            "--cache",
            str(cache_db),
        ]
    )
    assert rc == 0
    assert cache_db.exists()
    captured = capsys.readouterr()
    path_payload = json.loads(captured.out)
    assert path_payload["reachable"] is True
    assert path_payload["hop_count"] == 3

    # 3. offboard (--md)
    rc = main(
        [
            "offboard",
            "--input",
            str(tenant_json),
            "--user",
            "bob.ops@contoso-msp.com",
            "--md",
            str(offboard_md),
        ]
    )
    assert rc == 0
    assert offboard_md.exists()
    md_text = offboard_md.read_text(encoding="utf-8")
    assert "Owned App Registration (CRITICAL)" in md_text
    assert "Legacy-Sync-Daemon" in md_text

    # 4. audit (--md & --json)
    rc = main(
        [
            "audit",
            "--input",
            str(tenant_json),
            "--md",
            str(audit_md),
            "--json",
            str(audit_json),
        ]
    )
    assert rc == 0
    assert audit_md.exists()
    assert audit_json.exists()
    audit_payload = json.loads(audit_json.read_text(encoding="utf-8"))
    assert audit_payload["total_findings"] >= 8

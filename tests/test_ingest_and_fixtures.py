"""Unit tests for tenant fixture generation and JSON ingestion."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from iam_blast.fixtures import generate_sample_tenant
from iam_blast.ingest import load_tenant, save_tenant, tenant_from_dict


def test_generate_sample_tenant_roundtrip(tmp_path: Path) -> None:
    ref = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    tenant = generate_sample_tenant(reference_time=ref)

    out_file = save_tenant(tenant, tmp_path / "tenant.json")
    assert out_file.exists()

    loaded = load_tenant(out_file)
    assert loaded.tenant_id == tenant.tenant_id
    assert loaded.tenant_name == tenant.tenant_name
    assert len(loaded.users) == len(tenant.users)
    assert len(loaded.groups) == len(tenant.groups)
    assert len(loaded.roles) == len(tenant.roles)
    assert len(loaded.apps) == len(tenant.apps)
    assert len(loaded.mailboxes) == len(tenant.mailboxes)
    assert len(loaded.sharepoint_sites) == len(tenant.sharepoint_sites)


def test_load_tenant_missing_file(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_tenant(tmp_path / "nonexistent.json")


def test_tenant_from_dict_validation_error() -> None:
    with pytest.raises(ValueError, match="tenant_id"):
        tenant_from_dict({"tenant_name": "Test"})


def test_load_tenant_non_object_json(tmp_path: Path) -> None:
    bad_file = tmp_path / "bad.json"
    bad_file.write_text(json.dumps([1, 2, 3]), encoding="utf-8")
    with pytest.raises(ValueError, match="JSON object"):
        load_tenant(bad_file)

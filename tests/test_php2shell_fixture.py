"""The isolated PHP2Shell fixture must be repeatable and removable by ownership."""

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def module():
    spec = importlib.util.spec_from_file_location(
        "php2shell_fixture", ROOT / "scripts/php2shell_fixture.py"
    )
    assert spec is not None
    assert spec.loader is not None
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


def test_nginx_install_is_idempotent_and_route_local():
    fixture = module()
    original = """server {
    listen 80;
    location = /health { return 200; }
    location / { return 404; }
}

server { listen 8888; location / { return 404; } }
"""
    installed = fixture.install_nginx_text(original)
    assert fixture.install_nginx_text(installed) == installed
    assert installed.count(fixture.HTTP_MARKER_BEGIN) == 1
    assert installed.count(fixture.ROUTE_MARKER_BEGIN) == 1
    assert installed.index(fixture.ROUTE_MARKER_BEGIN) < installed.index(
        "    location / { return 404; }"
    )
    assert (
        "access_log /var/log/nginx/php2shell-823-access.jsonl php2shell_823;"
        in installed
    )
    assert "proxy_pass http://127.0.0.1:18088/;" in installed
    assert "proxy_set_header X-Request-ID $http_x_request_id;" in installed
    assert "server { listen 8888; location / { return 404; } }" in installed


def test_nginx_remove_restores_exact_source():
    fixture = module()
    original = """server {
    listen 80;
    location / { return 404; }
}
"""
    assert fixture.remove_nginx_text(fixture.install_nginx_text(original)) == original
    assert fixture.remove_nginx_text(original) == original


def test_nginx_install_fails_closed_on_ambiguous_fallback():
    fixture = module()
    with pytest.raises(ValueError, match="exactly one port-80 fallback"):
        fixture.install_nginx_text("server { listen 80; }\n")
    with pytest.raises(ValueError, match="exactly one port-80 fallback"):
        fixture.install_nginx_text(
            "server {\n    listen 80;\n"
            "    location / { return 404; }\n"
            "    location / { return 404; }\n}\n"
        )


def test_container_contract_is_pinned_loopback_only_and_owned():
    fixture = module()
    command = fixture.container_command(
        owner="fixture-owner", expires="2027-01-02T03:04:05Z"
    )
    assert fixture.IMAGE in command
    assert "127.0.0.1:18088:80" in command
    assert "0.0.0.0:18088:80" not in command
    assert "org.f5.demo.fixture=php2shell-823" in command
    assert "org.f5.demo.issue=823" in command
    assert "org.f5.demo.owner=fixture-owner" in command
    assert "org.f5.demo.expires=2027-01-02T03:04:05Z" in command
    assert "session.upload_progress.enabled=On" in command[-1]


def test_foreign_container_cannot_be_removed():
    fixture = module()
    with pytest.raises(ValueError, match="not owned"):
        fixture.require_owned_container({"Config": {"Labels": {}}})
    fixture.require_owned_container(
        {"Config": {"Labels": {"org.f5.demo.fixture": "php2shell-823"}}}
    )


def test_install_receipt_precedes_fixture_mutation_and_records_existing_vm(
    tmp_path, monkeypatch
):
    fixture = module()
    receipt_path = tmp_path / "private" / "receipt.json"
    observed = []

    def fake_install(config, owner, expires):
        receipt = json.loads(receipt_path.read_text())
        observed.append(receipt)
        assert receipt_path.stat().st_mode & 0o777 == 0o600
        return {"fixture": fixture.NAME, "verified": True}

    monkeypatch.setattr(fixture, "install", fake_install)
    metadata = {
        "azure_identity": "fixture-principal",
        "azure_subscription": "fixture-subscription",
        "resource_group": "fixture-resource-group",
        "vm": "fixture-vm",
        "resource_tags": {"issue": "823"},
        "owner": "fixture-owner",
        "expires": "2027-01-02T03:04:05Z",
    }
    result = fixture.install_recorded(
        tmp_path / "nginx.conf",
        "fixture-owner",
        "2027-01-02T03:04:05Z",
        metadata,
        receipt_path,
    )

    assert observed[0]["state"] == "installing"
    assert observed[0]["azure_identity"] == "fixture-principal"
    assert observed[0]["resource_tags"] == {"issue": "823"}
    assert observed[0]["owner"] == "fixture-owner"
    assert observed[0]["expires"] == "2027-01-02T03:04:05Z"
    assert result["state"] == "installed"


def test_install_failure_is_recorded_without_losing_predeployment_identity(
    tmp_path, monkeypatch
):
    fixture = module()
    receipt_path = tmp_path / "private" / "receipt.json"
    metadata = {
        "azure_identity": "fixture-principal",
        "azure_subscription": "fixture-subscription",
        "resource_group": "fixture-resource-group",
        "vm": "fixture-vm",
        "resource_tags": {"issue": "823"},
        "owner": "fixture-owner",
        "expires": "2027-01-02T03:04:05Z",
    }

    def fail_install(config, owner, expires):
        message = "synthetic failure"
        raise RuntimeError(message)

    monkeypatch.setattr(fixture, "install", fail_install)
    with pytest.raises(RuntimeError, match="synthetic failure"):
        fixture.install_recorded(
            tmp_path / "nginx.conf",
            "fixture-owner",
            "2027-01-02T03:04:05Z",
            metadata,
            receipt_path,
        )

    receipt = json.loads(receipt_path.read_text())
    assert receipt["state"] == "failed"
    assert receipt["failure_type"] == "RuntimeError"
    assert receipt["azure_identity"] == "fixture-principal"

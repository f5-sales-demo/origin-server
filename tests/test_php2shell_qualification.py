"""PHP2Shell qualification has only Yes, No, and failed outcomes."""

import base64
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
REQUEST_ID = "82f1c972-f5a7-4fd5-9956-bafd8eebf3b4"
TARGET_SIGNATURE = "200204115"


def module():
    spec = importlib.util.spec_from_file_location(
        "php2shell_qualification", ROOT / "scripts/php2shell_qualification.py"
    )
    assert spec is not None
    assert spec.loader is not None
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


def evidence(action: str, status: int, configured_action: str):
    request_id = REQUEST_ID
    return {
        "journal": {
            "completed": True,
            "requests": [{"request_id": request_id, "status": status}],
        },
        "waf_events": [
            {
                "request_id": request_id,
                "signature_id": "200204115",
                "action": action,
            }
        ],
        "access_events": [{"request_id": request_id, "status": status}],
        "configuration": {
            "deployment_verified": True,
            "route_verified": True,
            "policy_verified": True,
            "configured_actions": {"200204115": configured_action},
            "explanation": "Dedicated route and policy were read back after deployment.",
        },
        "remediation": ["Keep remediation scoped to /php2shell-823/."],
    }


def test_yes_requires_observed_block_and_exact_three_way_join():
    qualify = module()
    result = qualify.classify(evidence("block", 403, "block"), {"200204115"})
    assert result["result"] == "Yes"
    assert result["request_id"] == "82f1c972-f5a7-4fd5-9956-bafd8eebf3b4"

    missing_access = evidence("block", 403, "block")
    missing_access["access_events"] = []
    assert qualify.classify(missing_access, {"200204115"})["result"] == "failed"

    configured_only = evidence("allow", 200, "block")
    assert qualify.classify(configured_only, {"200204115"})["result"] == "failed"

    duplicate_access = evidence("block", 403, "block")
    duplicate_access["access_events"] *= 2
    assert qualify.classify(duplicate_access, {"200204115"})["result"] == "failed"

    wrong_status = evidence("block", 200, "block")
    assert qualify.classify(wrong_status, {"200204115"})["result"] == "failed"

    incomplete = evidence("block", 403, "block")
    incomplete["journal"]["completed"] = False
    assert qualify.classify(incomplete, {"200204115"})["result"] == "failed"

    non_target = evidence("block", 403, "block")
    assert qualify.classify(non_target, {"999999999"})["result"] == "failed"


def test_no_requires_observed_report_explanation_and_remediation():
    qualify = module()
    result = qualify.classify(evidence("report", 200, "report"), {"200204115"})
    assert result["result"] == "No"

    no_remediation = evidence("report", 200, "report")
    no_remediation["remediation"] = []
    assert qualify.classify(no_remediation, {"200204115"})["result"] == "failed"

    no_explanation = evidence("report", 200, "report")
    no_explanation["configuration"]["explanation"] = ""
    assert qualify.classify(no_explanation, {"200204115"})["result"] == "failed"

    generic_remediation = evidence("report", 200, "report")
    generic_remediation["remediation"] = ["Change the policy."]
    assert qualify.classify(generic_remediation, {"200204115"})["result"] == "failed"


@pytest.mark.parametrize("action", ["allow", "drop", "unknown", ""])
def test_every_other_observed_action_fails(action):
    qualify = module()
    assert (
        qualify.classify(evidence(action, 200, "block"), {"200204115"})["result"]
        == "failed"
    )


@pytest.mark.parametrize("collection", ["waf_events", "access_events"])
@pytest.mark.parametrize("malformed", [None, "event", 7, ["event"]])
def test_malformed_waf_or_access_event_fails_instead_of_raising(collection, malformed):
    qualify = module()
    malformed_evidence = evidence("block", 403, "block")
    malformed_evidence[collection].append(malformed)
    result = qualify.classify(malformed_evidence, {"200204115"})
    assert result["result"] == "failed"
    assert "malformed event" in result["reasons"][0]


def assembly_inputs(action="report", status=200, configured="SIG_REPORT"):
    source = evidence(action, status, configured)
    xcsh = {
        "status": "observed",
        "request": {"requestId": REQUEST_ID},
        "event": {
            "type": "waf_sec_event",
            "action": action,
            "recommendedAction": "block",
            "signatures": [{"id": TARGET_SIGNATURE}, {"id": "200004107"}],
            "virtualHost": "private-virtual-host",
        },
    }
    journal = {
        **source["journal"],
        "schema_version": 1,
        "owned_prefix": "/php2shell-823/",
    }
    journal["requests"][0]["path"] = "/php2shell-823/?private-query"
    readback = {
        **source["configuration"],
        "route": "/php2shell-823/",
        "policy": "private-policy",
        "explanation": "private-explanation",
    }
    return journal, xcsh, readback, source["access_events"]


@pytest.mark.parametrize(
    ("action", "status", "configured", "expected"),
    [
        ("BLOCK_REQUEST", 403, "SIG_BLOCK", "Yes"),
        (" REPORT ", 302, "SIG_REPORT", "No"),
        ("report", 403, "SIG_REPORT", "failed"),
        ("block", 200, "SIG_BLOCK", "failed"),
        ("block", 403, "SIG_REPORT", "failed"),
    ],
)
def test_assemble_normalizes_and_classifies_saved_evidence(
    action, status, configured, expected
):
    qualify = module()
    journal, xcsh, readback, access = assembly_inputs(action, status, configured)
    access.insert(0, {"request_id": "-", "status": 200})
    assembled = qualify.assemble_evidence(
        journal,
        {"details": {"evidence": xcsh}},
        readback,
        map(json.dumps, access),
        {TARGET_SIGNATURE},
    )
    assert "private-" not in json.dumps(assembled)
    assert len(assembled["access_events"]) == 1
    result = qualify.classify(assembled, {TARGET_SIGNATURE})
    assert result["result"] == expected
    if expected == "No":
        assert f"{TARGET_SIGNATURE}=report" in result["configuration_explanation"]
        assert "/php2shell-823/" in result["remediation"][0]


@pytest.mark.parametrize("source", ["journal", "access"])
@pytest.mark.parametrize("problem", ["missing", "duplicate", "different status"])
def test_assemble_preserves_failures_instead_of_discarding_conflicting_rows(
    source, problem
):
    qualify = module()
    journal, xcsh, readback, access = assembly_inputs()
    rows = journal["requests"] if source == "journal" else access
    if problem == "missing":
        rows.clear()
    elif problem == "duplicate":
        rows.append({**rows[0], "status": 201})
    else:
        rows[0]["status"] = 201
    assembled = qualify.assemble_evidence(
        journal, xcsh, readback, map(json.dumps, access), {TARGET_SIGNATURE}
    )
    result = qualify.classify(assembled, {TARGET_SIGNATURE})
    assert result["result"] == "failed"
    assert "request-ID join" in result["reasons"][0]


@pytest.mark.parametrize("status", ["missing", "ambiguous", "unavailable"])
def test_assemble_requires_observed_waf_evidence(status):
    qualify = module()
    journal, xcsh, readback, access = assembly_inputs()
    xcsh["status"] = status
    with pytest.raises(qualify.EvidenceError, match="one observed WAF event"):
        qualify.assemble_evidence(
            journal, xcsh, readback, map(json.dumps, access), {TARGET_SIGNATURE}
        )


def test_assemble_rejects_duplicate_intended_signatures():
    qualify = module()
    journal, xcsh, readback, access = assembly_inputs()
    xcsh["event"]["signatures"].append({"id": TARGET_SIGNATURE})
    with pytest.raises(qualify.EvidenceError, match="one intended signature"):
        qualify.assemble_evidence(
            journal, xcsh, readback, map(json.dumps, access), {TARGET_SIGNATURE}
        )


def test_assemble_cli_writes_private_evidence_and_fails_without_origin_row(
    tmp_path, monkeypatch, capsys
):
    qualify = module()
    journal, xcsh, readback, _ = assembly_inputs("block", 403, "SIG_BLOCK")
    journal_path = tmp_path / "journal.json"
    log_path = tmp_path / "access.jsonl"
    output = tmp_path / "evidence.json"
    log_path.touch()
    argv = [
        "php2shell_qualification.py",
        "assemble",
        "--access-log",
        str(log_path),
        "--signature",
        TARGET_SIGNATURE,
    ]
    for source, path, document in (
        ("--journal", journal_path, journal),
        ("--xcsh-waf", tmp_path / "waf.json", xcsh),
        ("--readback", tmp_path / "readback.json", readback),
    ):
        path.write_text(json.dumps(document))
        argv.extend([source, str(path)])
    argv.extend(["--output", str(output)])
    monkeypatch.setattr(sys, "argv", argv)
    assert qualify.main() == 1
    assert "request-ID join" in json.loads(capsys.readouterr().out)["reasons"][0]
    assert output.stat().st_mode & 0o777 == 0o600
    assert json.loads(output.read_text())["access_events"] == []

    original = journal_path.read_text()
    argv[-1] = str(journal_path)
    assert qualify.main() == 1
    assert "differ from all inputs" in json.loads(capsys.readouterr().out)["reasons"][0]
    assert journal_path.read_text() == original


def test_private_recipe_is_bounded_and_journal_omits_payload(tmp_path):
    qualify = module()
    secret = b"private multipart payload"
    query_material = "private-query-material"
    provenance: dict[str, str | list[str]] = {
        "cve": "CVE-2026-109618",
        "test_case": "session-upload-progress-1",
        "signature_ids": ["200204115", "200103697"],
    }
    recipe = {
        "schema_version": 1,
        "requests": [
            {
                "method": "POST",
                "path": f"/php2shell-823/index.php?probe={query_material}",
                "headers": {"Content-Type": "multipart/form-data; boundary=fixture"},
                "body_base64": base64.b64encode(secret).decode(),
                "provenance": provenance,
            }
        ],
    }
    path = tmp_path / "recipe.json"
    path.write_text(json.dumps(recipe))
    loaded = qualify.load_recipe(path)
    assert loaded[0]["body"] == secret
    journal_entry = qualify.journal_request(loaded[0], "request-id", 200)
    serialized = json.dumps(journal_entry)
    assert "private multipart payload" not in serialized
    assert query_material not in serialized
    assert "body_base64" not in serialized
    assert journal_entry["path"] == "/php2shell-823/index.php"
    assert journal_entry["query_bytes"] == len(f"probe={query_material}")
    assert len(journal_entry["query_sha256"]) == 64
    assert journal_entry["body_bytes"] == len(secret)
    assert len(journal_entry["body_sha256"]) == 64
    assert journal_entry["provenance"] == provenance


def test_recipe_rejects_out_of_scope_and_unbounded_requests(tmp_path):
    qualify = module()
    path = tmp_path / "recipe.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "requests": [
                    {
                        "method": "GET",
                        "path": "/not-owned",
                        "provenance": {
                            "cve": "CVE-2026-109618",
                            "test_case": "owned-prefix-1",
                            "signature_ids": ["200204115"],
                        },
                    }
                ],
            }
        )
    )
    with pytest.raises(ValueError, match="owned prefix"):
        qualify.load_recipe(path)

    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "requests": [
                    {
                        "method": "GET",
                        "path": "/php2shell-823/",
                        "provenance": {
                            "cve": "CVE-2026-109618",
                            "test_case": "request-count-1",
                            "signature_ids": ["200204115"],
                        },
                    }
                ]
                * (qualify.MAX_REQUESTS + 1),
            }
        )
    )
    with pytest.raises(ValueError, match="request count"):
        qualify.load_recipe(path)

    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "requests": [
                    {
                        "method": "POST",
                        "path": "/php2shell-823/",
                        "body_base64": base64.b64encode(
                            b"x" * (qualify.MAX_BODY_BYTES + 1)
                        ).decode(),
                        "provenance": {
                            "cve": "CVE-2026-109618",
                            "test_case": "body-limit-1",
                            "signature_ids": ["200204115"],
                        },
                    }
                ],
            }
        )
    )
    with pytest.raises(ValueError, match="body exceeds"):
        qualify.load_recipe(path)

    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "requests": [
                    {
                        "method": "POST",
                        "path": "/php2shell-823/",
                        "delay_seconds": qualify.MAX_DELAY_SECONDS + 1,
                        "provenance": {
                            "cve": "CVE-2026-109619",
                            "test_case": "delay-limit-1",
                            "signature_ids": ["200204113"],
                        },
                    }
                ],
            }
        )
    )
    with pytest.raises(ValueError, match="delay"):
        qualify.load_recipe(path)


@pytest.mark.parametrize(
    "path_value",
    [
        "/php2shell-823/../not-owned",
        "/php2shell-823/%2e%2e/not-owned",
        "/php2shell-823/\\..\\not-owned",
        "/php2shell-823/ok#fragment",
        "/php2shell-823/ok\nX-Injected: true",
    ],
)
def test_recipe_rejects_paths_that_can_escape_or_change_the_owned_route(
    tmp_path, path_value
):
    qualify = module()
    path = tmp_path / "recipe.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "requests": [
                    {
                        "method": "GET",
                        "path": path_value,
                        "provenance": {
                            "cve": "CVE-2026-109618",
                            "test_case": "path-scope-1",
                            "signature_ids": ["200204115"],
                        },
                    }
                ],
            }
        )
    )
    with pytest.raises(ValueError, match="owned prefix"):
        qualify.load_recipe(path)


@pytest.mark.parametrize(
    ("provenance", "message"),
    [
        ({}, "unknown CVE"),
        (
            {
                "cve": "CVE-2026-109618",
                "test_case": "bad test case",
                "signature_ids": ["200204115"],
            },
            "test_case",
        ),
        (
            {
                "cve": "CVE-2026-109619",
                "test_case": "unknown-signature-1",
                "signature_ids": ["999999999"],
            },
            "signature_ids",
        ),
        (
            {
                "cve": "CVE-2026-109619",
                "test_case": "malformed-signature-1",
                "signature_ids": [["200204113"]],
            },
            "signature_ids",
        ),
    ],
)
def test_recipe_requires_known_cve_test_case_and_target_signatures(
    tmp_path, provenance, message
):
    qualify = module()
    path = tmp_path / "recipe.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "requests": [
                    {
                        "method": "GET",
                        "path": "/php2shell-823/",
                        "provenance": provenance,
                    }
                ],
            }
        )
    )
    with pytest.raises(ValueError, match=message):
        qualify.load_recipe(path)

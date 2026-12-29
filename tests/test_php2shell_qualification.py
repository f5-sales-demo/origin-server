"""PHP2Shell qualification has only Yes, No, and failed outcomes."""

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
    access = {"request_id": request_id, "status": status}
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
        "access_events": [] if action == "block" else [access],
        "edge_access_events": (
            [{**access, "upstream_forwarded": False}] if action == "block" else []
        ),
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
    missing_access["edge_access_events"] = []
    assert qualify.classify(missing_access, {"200204115"})["result"] == "failed"

    configured_only = evidence("allow", 200, "block")
    assert qualify.classify(configured_only, {"200204115"})["result"] == "failed"

    duplicate_access = evidence("block", 403, "block")
    duplicate_access["edge_access_events"] *= 2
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


def test_origin_only_403_cannot_prove_an_edge_block():
    qualify = module()
    document = evidence("block", 403, "block")
    del document["edge_access_events"]
    document["access_events"] = [{"request_id": REQUEST_ID, "status": 403}]
    assert qualify.classify(document, {TARGET_SIGNATURE})["result"] == "failed"


@pytest.mark.parametrize("forwarded", [True, None, 0, "false"])
def test_edge_block_requires_explicit_boolean_no_forwarding(forwarded):
    qualify = module()
    document = evidence("block", 403, "block")
    document["edge_access_events"][0]["upstream_forwarded"] = forwarded
    assert qualify.classify(document, {TARGET_SIGNATURE})["result"] == "failed"


def test_origin_observation_contradicts_edge_block_even_with_different_status():
    qualify = module()
    document = evidence("block", 403, "block")
    document["access_events"] = [{"request_id": REQUEST_ID, "status": 200}]
    assert qualify.classify(document, {TARGET_SIGNATURE})["result"] == "failed"


def test_two_complete_joins_cannot_produce_a_binary_result():
    qualify = module()
    blocked = evidence("block", 403, "block")
    other_id = "a10f5156-c85a-4875-b444-50e51da9e0e6"
    for rows in (
        blocked["journal"]["requests"],
        blocked["waf_events"],
        blocked["edge_access_events"],
    ):
        rows.append({**rows[0], "request_id": other_id})
    assert qualify.classify(blocked, {TARGET_SIGNATURE})["result"] == "failed"


@pytest.mark.parametrize(
    ("edge_status", "forwarded", "expected"),
    [(200, True, "No"), (200, False, "failed"), (403, True, "failed")],
)
def test_report_requires_consistent_optional_edge_evidence(
    edge_status, forwarded, expected
):
    qualify = module()
    document = evidence("report", 200, "report")
    document["edge_access_events"] = [
        {
            "request_id": REQUEST_ID,
            "status": edge_status,
            "upstream_forwarded": forwarded,
        }
    ]
    assert qualify.classify(document, {TARGET_SIGNATURE})["result"] == expected
    document["access_events"].clear()
    assert qualify.classify(document, {TARGET_SIGNATURE})["result"] == "failed"


@pytest.mark.parametrize("action", ["allow", "drop", "unknown", ""])
def test_every_other_observed_action_fails(action):
    qualify = module()
    assert (
        qualify.classify(evidence(action, 200, "block"), {"200204115"})["result"]
        == "failed"
    )


@pytest.mark.parametrize(
    "collection", ["waf_events", "access_events", "edge_access_events"]
)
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
    return journal, xcsh, readback, [{"request_id": REQUEST_ID, "status": status}]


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
    edge = []
    if action.strip().lower() in {"block", "block_request"}:
        edge.append(
            {
                **access.pop(),
                "upstream_forwarded": False,
                "upstream_host": "private-origin",
            }
        )
    access.insert(0, {"request_id": "-", "status": 200})
    assembled = qualify.assemble_evidence(
        journal,
        {"details": {"evidence": xcsh}},
        readback,
        map(json.dumps, access),
        {TARGET_SIGNATURE},
        edge_access_lines=map(json.dumps, edge),
    )
    assert "private-" not in json.dumps(assembled)
    assert len(assembled["access_events"]) + len(assembled["edge_access_events"]) == 1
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


@pytest.mark.parametrize("with_edge", [False, True])
def test_assemble_cli_requires_edge_log_for_block_and_writes_private_evidence(
    tmp_path, monkeypatch, capsys, with_edge
):
    qualify = module()
    journal, xcsh, readback, _ = assembly_inputs("block", 403, "SIG_BLOCK")
    journal_path = tmp_path / "journal.json"
    log_path = tmp_path / "edge.jsonl"
    output = tmp_path / "evidence.json"
    log_path.write_text(
        json.dumps(
            {"request_id": REQUEST_ID, "status": 403, "upstream_forwarded": False}
        )
        + "\n"
        if with_edge
        else ""
    )
    argv = [
        "php2shell_qualification.py",
        "assemble",
        "--edge-access-log",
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
    assert qualify.main() == (0 if with_edge else 1)
    assert json.loads(capsys.readouterr().out)["result"] == (
        "Yes" if with_edge else "failed"
    )
    assert output.stat().st_mode & 0o777 == 0o600
    saved = json.loads(output.read_text())
    assert saved["access_events"] == []
    assert len(saved["edge_access_events"]) == int(with_edge)
    assert qualify.classify(saved, {TARGET_SIGNATURE})["result"] == (
        "Yes" if with_edge else "failed"
    )

    argv.extend(["--origin-access-log", str(log_path)])
    assert qualify.main() == 1
    assert "separate input" in json.loads(capsys.readouterr().out)["reasons"][0]
    del argv[-2:]

    original = journal_path.read_text()
    argv[-1] = str(journal_path)
    assert qualify.main() == 1
    assert "differ from all inputs" in json.loads(capsys.readouterr().out)["reasons"][0]
    assert journal_path.read_text() == original


def test_assemble_rejects_unknown_edge_forwarding_state():
    qualify = module()
    journal, xcsh, readback, access = assembly_inputs("block", 403, "SIG_BLOCK")
    with pytest.raises(qualify.EvidenceError, match="boolean upstream_forwarded"):
        qualify.assemble_evidence(
            journal,
            xcsh,
            readback,
            (),
            {TARGET_SIGNATURE},
            edge_access_lines=map(json.dumps, access),
        )


def test_classify_cli_reports_malformed_input_without_echoing_it(
    tmp_path, monkeypatch, capsys
):
    qualify = module()
    path = tmp_path / "invalid.json"
    path.write_text("private malformed evidence")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "php2shell_qualification.py",
            "classify",
            "--evidence",
            str(path),
            "--signature",
            TARGET_SIGNATURE,
        ],
    )
    assert qualify.main() == 1
    assert json.loads(capsys.readouterr().out) == {
        "result": "failed",
        "reasons": ["could not read the evidence document"],
    }

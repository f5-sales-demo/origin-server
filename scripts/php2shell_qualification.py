#!/usr/bin/env python3
# ruff: noqa: EM101, TRY003, TRY004
"""Send bounded private PHP2Shell recipes and classify correlated WAF evidence."""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import http.cookiejar
import json
import re
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterable
    from typing import TypeGuard

OWNED_PREFIX = "/php2shell-823/"
MAX_REQUESTS = 16
MAX_BODY_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 8 * 1024 * 1024
MAX_DELAY_SECONDS = 2.0
MAX_HEADERS = 24
MAX_HEADER_BYTES = 8192
MAX_TEST_CASE_LENGTH = 128
BLOCKED_STATUSES = {403}
SUCCESS_STATUS_MIN = 200
SUCCESS_STATUS_MAX = 400
HTTP_STATUS_MIN = 100
HTTP_STATUS_MAX = 599
ALLOWED_METHODS = {"GET", "HEAD", "POST"}
FORBIDDEN_HEADERS = {"authorization", "host", "proxy-authorization", "x-request-id"}
KNOWN_CVES = frozenset({"CVE-2026-109618", "CVE-2026-109619"})
TARGET_SIGNATURES = frozenset({"200204115", "200103697", "200204113"})
VERIFICATION_FIELDS = ("deployment_verified", "route_verified", "policy_verified")
SIGNATURE_ID = re.compile(r"[0-9]{1,15}")
REQUEST_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE)


class EvidenceError(ValueError):
    """Describe an evidence error without copying private input."""


class NoRedirects(urllib.request.HTTPRedirectHandler):
    """Keep every private request on the explicitly selected target."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        """Reject every redirect so traffic cannot escape the selected origin."""
        raise urllib.error.HTTPError(
            req.full_url, code, "redirect refused", headers, fp
        )


def _body(entry: dict[str, Any]) -> bytes:
    encoded = entry.get("body_base64", "")
    if not isinstance(encoded, str):
        raise ValueError("body_base64 must be a string")
    try:
        body = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error) as error:
        raise ValueError("body_base64 is invalid") from error
    if len(body) > MAX_BODY_BYTES:
        raise ValueError("request body exceeds the byte limit")
    return body


def _headers(entry: dict[str, Any]) -> dict[str, str]:
    headers = entry.get("headers", {})
    if not isinstance(headers, dict) or len(headers) > MAX_HEADERS:
        raise ValueError("request headers exceed the count limit")
    validated = {}
    total = 0
    for name, value in headers.items():
        if not isinstance(name, str) or not isinstance(value, str):
            raise ValueError("request headers must contain strings")
        if name.lower() in FORBIDDEN_HEADERS or not name or ":" in name:
            raise ValueError("request contains a forbidden header")
        if any(character in name + value for character in "\r\n\0"):
            raise ValueError("request header contains a control character")
        total += len(name.encode()) + len(value.encode())
        validated[name] = value
    if total > MAX_HEADER_BYTES:
        raise ValueError("request headers exceed the byte limit")
    return validated


def _provenance(entry: dict[str, Any]) -> dict[str, Any]:
    provenance = entry.get("provenance")
    if not isinstance(provenance, dict):
        raise ValueError("request provenance must be an object")
    cve = provenance.get("cve")
    if cve not in KNOWN_CVES:
        raise ValueError("request provenance contains an unknown CVE")
    test_case = provenance.get("test_case")
    if (
        not isinstance(test_case, str)
        or not test_case
        or len(test_case) > MAX_TEST_CASE_LENGTH
        or not all(
            character.isalnum() or character in "_.:-" for character in test_case
        )
    ):
        raise ValueError("request provenance test_case is invalid")
    signature_ids = provenance.get("signature_ids")
    if (
        not isinstance(signature_ids, list)
        or not signature_ids
        or not all(isinstance(signature, str) for signature in signature_ids)
        or len(signature_ids) != len(set(signature_ids))
        or not all(signature in TARGET_SIGNATURES for signature in signature_ids)
    ):
        raise ValueError("request provenance signature_ids are invalid")
    return {
        "cve": cve,
        "test_case": test_case,
        "signature_ids": signature_ids,
    }


def _request_path(value: Any) -> str:
    """Keep request routing on the dedicated fixture path after normalization."""
    if not isinstance(value, str) or any(character in value for character in "\r\n\0"):
        raise ValueError("request path must stay within the owned prefix")
    parsed = urllib.parse.urlsplit(value)
    segments = parsed.path.split("/")
    if not parsed.path.startswith(OWNED_PREFIX) or any(
        (parsed.scheme, parsed.netloc, parsed.fragment)
    ):
        raise ValueError("request path must stay within the owned prefix")
    if any(character in parsed.path for character in "%\\") or any(
        segment in (".", "..") for segment in segments
    ):
        raise ValueError("request path must stay within the owned prefix")
    return value


def load_recipe(path: Path) -> list[dict[str, Any]]:
    """Load a private request sequence only after enforcing hard safety bounds."""
    document = json.loads(path.read_text())
    if not isinstance(document, dict) or document.get("schema_version") != 1:
        raise ValueError("recipe schema_version must be 1")
    requests = document.get("requests")
    if not isinstance(requests, list) or not 1 <= len(requests) <= MAX_REQUESTS:
        raise ValueError("recipe request count is outside the limit")
    loaded = []
    total = 0
    for entry in requests:
        if not isinstance(entry, dict):
            raise ValueError("recipe requests must be objects")
        method = entry.get("method", "GET")
        path_value = _request_path(entry.get("path"))
        delay = entry.get("delay_seconds", 0)
        if method not in ALLOWED_METHODS:
            raise ValueError("request method is not permitted")
        if not isinstance(delay, (int, float)) or not 0 <= delay <= MAX_DELAY_SECONDS:
            raise ValueError("request delay exceeds the limit")
        body = _body(entry)
        total += len(body)
        if total > MAX_TOTAL_BYTES:
            raise ValueError("recipe body total exceeds the byte limit")
        loaded.append(
            {
                "method": method,
                "path": path_value,
                "headers": _headers(entry),
                "body": body,
                "delay_seconds": float(delay),
                "provenance": _provenance(entry),
            }
        )
    return loaded


def journal_request(
    request: dict[str, Any], request_id: str, status: int
) -> dict[str, Any]:
    """Describe a request without retaining its payload or header values."""
    body = request.get("body", b"")
    parsed_path = urllib.parse.urlsplit(request["path"])
    query = parsed_path.query.encode()
    return {
        "request_id": request_id,
        "method": request["method"],
        "path": parsed_path.path,
        "query_bytes": len(query),
        "query_sha256": hashlib.sha256(query).hexdigest(),
        "header_names": sorted(name.lower() for name in request.get("headers", {})),
        "body_bytes": len(body),
        "body_sha256": hashlib.sha256(body).hexdigest(),
        "status": status,
        "provenance": request["provenance"],
    }


def _base_url(value: str) -> str:
    parsed = urllib.parse.urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.path not in ("", "/")
        or any((parsed.query, parsed.fragment, parsed.username, parsed.password))
    ):
        raise ValueError(
            "base URL must be an HTTPS origin without credentials or a path"
        )
    return value.rstrip("/")


def _atomic_json(path: Path, document: dict[str, Any]) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    temporary = path.with_name("." + path.name + ".tmp")
    temporary.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    temporary.chmod(0o600)
    temporary.replace(path)


def send(recipe: list[dict[str, Any]], base_url: str, journal: Path) -> dict[str, Any]:
    """Send the bounded sequence with cookie continuity and durable sanitized progress."""
    base = _base_url(base_url)
    opener = urllib.request.build_opener(
        NoRedirects(), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
    )
    output: dict[str, Any] = {
        "schema_version": 1,
        "target_origin_sha256": hashlib.sha256(base.encode()).hexdigest(),
        "owned_prefix": OWNED_PREFIX,
        "requests": [],
        "completed": False,
    }
    _atomic_json(journal, output)
    for entry in recipe:
        request_id = str(uuid.uuid4())
        headers = {**entry["headers"], "X-Request-ID": request_id}
        request = urllib.request.Request(  # noqa: S310 - HTTPS-only base URL is validated above
            base + entry["path"],
            data=entry["body"] if entry["method"] == "POST" else None,
            headers=headers,
            method=entry["method"],
        )
        try:
            with opener.open(request, timeout=20) as response:
                status = response.status
                response.read(65537)
        except urllib.error.HTTPError as error:
            status = error.code
            error.read(65537)
        output["requests"].append(journal_request(entry, request_id, status))
        _atomic_json(journal, output)
        if entry["delay_seconds"]:
            time.sleep(entry["delay_seconds"])
    output["completed"] = True
    _atomic_json(journal, output)
    return output


def _failure(*reasons: str) -> dict[str, Any]:
    return {"result": "failed", "reasons": list(reasons)}


def _evidence_object(value: Any, reason: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise EvidenceError(reason)
    return value


def _action(value: Any, aliases: dict[str, str]) -> str:
    if not isinstance(value, str):
        raise EvidenceError("signature action is absent or malformed")
    normalized = value.strip().lower()
    if normalized not in aliases:
        raise EvidenceError("signature action is unrecognized")
    return aliases[normalized]


def _waf_event(
    document: dict[str, Any], intended_signatures: set[str]
) -> dict[str, str]:
    if "details" in document:
        details = _evidence_object(document["details"], "xcsh details are malformed")
        document = _evidence_object(details.get("evidence"), "xcsh evidence is absent")
    if document.get("status") != "observed":
        raise EvidenceError("xcsh must report one observed WAF event")
    request = _evidence_object(document.get("request"), "xcsh request is absent")
    request_id = request.get("requestId")
    if not isinstance(request_id, str) or not REQUEST_ID.fullmatch(request_id):
        raise EvidenceError("xcsh request ID is not a UUID")
    event = _evidence_object(document.get("event"), "xcsh WAF event is absent")
    event_type = event.get("type")
    if not isinstance(event_type, str) or event_type.lower() != "waf_sec_event":
        raise EvidenceError("xcsh event is not a WAF security event")
    signatures = event.get("signatures")
    if not isinstance(signatures, list):
        raise EvidenceError("xcsh WAF event signatures are malformed")
    matched = []
    for signature in signatures:
        row = _evidence_object(signature, "xcsh WAF signature is malformed")
        signature_id = row.get("id")
        if not isinstance(signature_id, str) or not SIGNATURE_ID.fullmatch(
            signature_id
        ):
            raise EvidenceError("xcsh WAF signature ID is malformed")
        if signature_id in intended_signatures:
            matched.append(signature_id)
    if len(matched) != 1:
        raise EvidenceError("expected exactly one intended signature in the WAF event")
    action = _action(
        event.get("action"),
        {
            "block": "block",
            "blocked": "block",
            "block_request": "block",
            "report": "report",
        },
    )
    return {"request_id": request_id, "signature_id": matched[0], "action": action}


def _readback_configuration(readback: dict[str, Any]) -> dict[str, Any]:
    if readback.get("route") != OWNED_PREFIX:
        raise EvidenceError("configuration readback must identify the dedicated route")
    flags = {field: readback.get(field) for field in VERIFICATION_FIELDS}
    if not all(isinstance(value, bool) for value in flags.values()):
        raise EvidenceError("configuration verification flags must be booleans")
    raw_actions = _evidence_object(
        readback.get("configured_actions"), "configured signature actions are absent"
    )
    aliases = {
        "block": "block",
        "sig_block": "block",
        "report": "report",
        "sig_report": "report",
        "ignore": "ignore",
        "sig_ignore": "ignore",
    }
    actions = {
        signature: _action(raw_actions[signature], aliases)
        for signature in sorted(TARGET_SIGNATURES.intersection(raw_actions))
    }
    summary = ", ".join(f"{key}={value}" for key, value in actions.items())
    return {
        **flags,
        "configured_actions": actions,
        "explanation": f"Configured signature actions on {OWNED_PREFIX} are {summary}.",
    }


def _http_status(value: Any) -> TypeGuard[int]:
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and HTTP_STATUS_MIN <= value <= HTTP_STATUS_MAX
    )


def _matching_rows(
    rows: Iterable[Any], request_id: str, source: str, *, edge: bool = False
) -> list[dict[str, Any]]:
    matches = []
    for value in rows:
        row = _evidence_object(value, f"{source} contains a malformed row")
        row_id, status = row.get("request_id"), row.get("status")
        if not isinstance(row_id, str) or not _http_status(status):
            message = f"{source} contains a malformed request ID or HTTP status"
            raise EvidenceError(message)
        if row_id == request_id:
            match = {"request_id": row_id, "status": status}
            if edge:
                forwarded = row.get("upstream_forwarded")
                if not isinstance(forwarded, bool):
                    raise EvidenceError(
                        "edge access row requires a boolean upstream_forwarded"
                    )
                match["upstream_forwarded"] = forwarded
            matches.append(match)
    return matches


def assemble_evidence(
    journal: dict[str, Any],
    xcsh: dict[str, Any],
    readback: dict[str, Any],
    access_lines: Iterable[str],
    intended_signatures: set[str],
    *,
    edge_access_lines: Iterable[str] = (),
) -> dict[str, Any]:
    """Project existing telemetry onto the classifier's evidence schema."""
    if not intended_signatures or not intended_signatures <= TARGET_SIGNATURES:
        raise EvidenceError("an intended target signature set is required")
    waf = _waf_event(xcsh, intended_signatures)
    request_id = waf["request_id"]
    journal_rows = journal.get("requests")
    if (
        journal.get("schema_version") != 1
        or journal.get("owned_prefix") != OWNED_PREFIX
        or not isinstance(journal.get("completed"), bool)
        or not isinstance(journal_rows, list)
    ):
        raise EvidenceError("client journal is malformed")
    configuration = _readback_configuration(readback)
    signature = waf["signature_id"]
    remediation = []
    if configuration["configured_actions"].get(signature) == "report":
        instruction = (
            f"Set signature {signature} to block in the WAF policy for {OWNED_PREFIX} "
            "and verify the effective route policy."
        )
        remediation.append(instruction)
    return {
        "journal": {
            "completed": journal["completed"],
            "requests": _matching_rows(journal_rows, request_id, "client journal"),
        },
        "waf_events": [waf],
        "access_events": _matching_rows(
            (json.loads(line) for line in access_lines if line.strip()),
            request_id,
            "origin access log",
        ),
        "edge_access_events": _matching_rows(
            (json.loads(line) for line in edge_access_lines if line.strip()),
            request_id,
            "edge access log",
            edge=True,
        ),
        "configuration": configuration,
        "remediation": remediation,
    }


def _write_evidence(path: Path, document: dict[str, Any]) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, delete=False
    ) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(document, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def _validated_configuration(configuration: Any) -> dict[str, Any]:
    if not isinstance(configuration, dict):
        raise EvidenceError("configuration evidence is absent")
    if not all(configuration.get(field) is True for field in VERIFICATION_FIELDS):
        raise EvidenceError("deployment, route, and policy must all be verified")
    if not isinstance(configuration.get("configured_actions"), dict):
        raise EvidenceError("configured signature actions are absent")
    explanation = configuration.get("explanation")
    if not isinstance(explanation, str) or not explanation.strip():
        raise EvidenceError("configuration explanation is absent")
    return configuration


def _matches_status(rows: list[dict[str, Any]], status: int) -> bool:
    return (
        len(rows) == 1
        and _http_status(rows[0].get("status"))
        and rows[0]["status"] == status
    )


def _access_confirms(
    action: Any,
    status: int,
    origin: list[dict[str, Any]],
    edge: list[dict[str, Any]],
) -> bool:
    if action == "block":
        return (
            _matches_status(edge, status)
            and edge[0].get("upstream_forwarded") is False
            and not origin
        )
    if action == "report":
        return _matches_status(origin, status) and (
            not edge
            or (
                _matches_status(edge, status)
                and edge[0].get("upstream_forwarded") is True
            )
        )
    return False


def _join_events(
    journal: list[dict[str, Any]],
    waf_events: list[dict[str, Any]],
    access_events: list[dict[str, Any]],
    edge_access_events: list[dict[str, Any]],
    intended_signatures: set[str],
) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    counts = Counter(
        row["request_id"] for row in journal if isinstance(row.get("request_id"), str)
    )
    joined = []
    for request in journal:
        request_id = request.get("request_id")
        status = request.get("status")
        if not isinstance(request_id, str) or not request_id or counts[request_id] != 1:
            continue
        waf = [row for row in waf_events if row.get("request_id") == request_id]
        if len(waf) != 1:
            continue
        signature = waf[0].get("signature_id")
        if (
            isinstance(signature, str)
            and signature in intended_signatures
            and _http_status(status)
        ):
            origin = [
                row for row in access_events if row.get("request_id") == request_id
            ]
            edge = [
                row for row in edge_access_events if row.get("request_id") == request_id
            ]
            if _access_confirms(waf[0].get("action"), status, origin, edge):
                joined.append((request, waf[0]))
    return joined


def _validated_join(
    evidence: dict[str, Any], intended_signatures: set[str]
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    configuration = _validated_configuration(evidence.get("configuration"))
    journal_document = evidence.get("journal")
    if (
        not isinstance(journal_document, dict)
        or journal_document.get("completed") is not True
    ):
        raise EvidenceError("request journal is absent or incomplete")
    journal = journal_document.get("requests", [])
    waf_events = evidence.get("waf_events", [])
    access_events = evidence.get("access_events", [])  # origin observations
    edge_access_events = evidence.get("edge_access_events", [])
    for source, events in (
        ("client journal entries", journal),
        ("WAF events", waf_events),
        ("origin access events", access_events),
        ("edge access events", edge_access_events),
    ):
        if not isinstance(events, list):
            raise EvidenceError("event collections are malformed")
        if not all(isinstance(event, dict) for event in events):
            message = f"{source} contain a malformed event"
            raise EvidenceError(message)
    joined = _join_events(
        journal, waf_events, access_events, edge_access_events, intended_signatures
    )
    if len(joined) != 1:
        raise EvidenceError(
            "expected one client/WAF/access request-ID join with consistent forwarding evidence"
        )
    request, event = joined[0]
    return configuration, request, event


def _classify_match(
    configuration: dict[str, Any],
    request: dict[str, Any],
    event: dict[str, Any],
    remediation: Any,
) -> dict[str, Any]:
    signature = event["signature_id"]
    action = event.get("action")
    configured = configuration["configured_actions"].get(signature)
    if configured != action:
        return _failure("observed and configured signature actions differ")
    status = request.get("status")
    common = {
        "request_id": request["request_id"],
        "signature_id": signature,
        "configuration_explanation": configuration["explanation"],
    }
    if action == "block" and status in BLOCKED_STATUSES:
        return {"result": "Yes", **common}
    if (
        action == "report"
        and isinstance(status, int)
        and SUCCESS_STATUS_MIN <= status < SUCCESS_STATUS_MAX
    ):
        if (
            isinstance(remediation, list)
            and remediation
            and all(isinstance(item, str) and item.strip() for item in remediation)
            and any(OWNED_PREFIX in item for item in remediation)
        ):
            return {"result": "No", **common, "remediation": remediation}
        return _failure("No requires nonempty route-specific remediation")
    return _failure("observed action and client status do not meet Yes or No criteria")


def classify(evidence: dict[str, Any], intended_signatures: set[str]) -> dict[str, Any]:
    """Return Yes or No only for one exact, configured, three-way event join."""
    if not intended_signatures:
        return _failure("intended signature set is empty")
    if not intended_signatures <= TARGET_SIGNATURES:
        return _failure("intended signature set contains a non-target signature")
    if not isinstance(evidence, dict):
        return _failure("evidence document is malformed")
    try:
        configuration, request, event = _validated_join(evidence, intended_signatures)
    except EvidenceError as error:
        return _failure(str(error))
    return _classify_match(configuration, request, event, evidence.get("remediation"))


def _assemble_from_files(args: argparse.Namespace) -> dict[str, Any]:
    sources = (args.journal, args.xcsh_waf, args.readback, args.access_log)
    try:
        output = args.output.resolve()
        if any(
            output == path.resolve()
            for path in (*sources, args.edge_access_log)
            if path is not None
        ):
            return _failure("evidence output must differ from all inputs")
        if args.edge_access_log is not None and any(
            args.edge_access_log.samefile(path) for path in sources if path is not None
        ):
            return _failure("edge access log must come from a separate input")
        journal, xcsh, readback = (
            _evidence_object(json.loads(path.read_text(encoding="utf-8")), reason)
            for path, reason in (
                (args.journal, "client journal is malformed"),
                (args.xcsh_waf, "xcsh evidence is malformed"),
                (args.readback, "configuration readback is malformed"),
            )
        )
        signatures = set(args.signature)
        with ExitStack() as logs:
            origin_lines = (
                logs.enter_context(args.access_log.open(encoding="utf-8"))
                if args.access_log is not None
                else ()
            )
            edge_lines = (
                logs.enter_context(args.edge_access_log.open(encoding="utf-8"))
                if args.edge_access_log is not None
                else ()
            )
            evidence = assemble_evidence(
                journal,
                xcsh,
                readback,
                origin_lines,
                signatures,
                edge_access_lines=edge_lines,
            )
        _write_evidence(args.output, evidence)
    except EvidenceError as error:
        return _failure(str(error))
    except (OSError, ValueError, RuntimeError):
        return _failure("could not read evidence inputs or write the output")
    return classify(evidence, signatures)


def main() -> int:
    """Send private requests, assemble stored evidence, or classify evidence."""
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    sender = subparsers.add_parser("send")
    sender.add_argument("--recipe", type=Path, required=True)
    sender.add_argument("--base-url", required=True)
    sender.add_argument("--journal", type=Path, required=True)
    qualifier = subparsers.add_parser("classify")
    qualifier.add_argument("--evidence", type=Path, required=True)
    qualifier.add_argument("--signature", action="append", required=True)
    assembler = subparsers.add_parser("assemble")
    assembler.add_argument("--journal", type=Path, required=True)
    assembler.add_argument("--xcsh-waf", type=Path, required=True)
    assembler.add_argument("--readback", type=Path, required=True)
    assembler.add_argument(
        "--access-log", "--origin-access-log", type=Path, help="origin access log JSONL"
    )
    assembler.add_argument(
        "--edge-access-log", type=Path, help="independent edge access log JSONL"
    )
    assembler.add_argument("--output", type=Path, required=True)
    assembler.add_argument("--signature", action="append", required=True)
    args = parser.parse_args()
    if args.command == "send":
        result = send(load_recipe(args.recipe), args.base_url, args.journal)
        print(json.dumps(result, sort_keys=True))
        return 0
    if args.command == "assemble":
        result = _assemble_from_files(args)
    else:
        result = classify(json.loads(args.evidence.read_text()), set(args.signature))
    print(json.dumps(result, sort_keys=True))
    return 0 if result["result"] in ("Yes", "No") else 1


if __name__ == "__main__":
    raise SystemExit(main())

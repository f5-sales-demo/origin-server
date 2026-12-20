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
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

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
ALLOWED_METHODS = {"GET", "HEAD", "POST"}
FORBIDDEN_HEADERS = {"authorization", "host", "proxy-authorization", "x-request-id"}
KNOWN_CVES = frozenset({"CVE-2026-109618", "CVE-2026-109619"})
TARGET_SIGNATURES = frozenset({"200204115", "200103697", "200204113"})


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
    if (
        not parsed.path.startswith(OWNED_PREFIX)
        or parsed.scheme
        or parsed.netloc
        or parsed.fragment
        or "%" in parsed.path
        or "\\" in parsed.path
        or any(segment in (".", "..") for segment in segments)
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


def _configuration(configuration: Any) -> str | None:
    if not isinstance(configuration, dict):
        return "configuration evidence is absent"
    if not all(
        configuration.get(field) is True
        for field in ("deployment_verified", "route_verified", "policy_verified")
    ):
        return "deployment, route, and policy must all be verified"
    if not isinstance(configuration.get("configured_actions"), dict):
        return "configured signature actions are absent"
    if not str(configuration.get("explanation", "")).strip():
        return "configuration explanation is absent"
    return None


def classify(  # noqa: PLR0911 - each fail-closed boundary returns its exact reason
    evidence: dict[str, Any], intended_signatures: set[str]
) -> dict[str, Any]:
    """Return Yes or No only for one exact, configured, three-way event join."""
    if not intended_signatures:
        return _failure("intended signature set is empty")
    if not intended_signatures <= TARGET_SIGNATURES:
        return _failure("intended signature set contains a non-target signature")
    if not isinstance(evidence, dict):
        return _failure("evidence document is malformed")
    config_error = _configuration(evidence.get("configuration"))
    if config_error:
        return _failure(config_error)
    journal_document = evidence.get("journal")
    if (
        not isinstance(journal_document, dict)
        or journal_document.get("completed") is not True
    ):
        return _failure("request journal is absent or incomplete")
    journal = journal_document.get("requests", [])
    waf_events = evidence.get("waf_events", [])
    access_events = evidence.get("access_events", [])
    if not all(
        isinstance(events, list) for events in (journal, waf_events, access_events)
    ):
        return _failure("event collections are malformed")
    if not all(isinstance(event, dict) for event in waf_events):
        return _failure("WAF events contain a malformed event")
    if not all(isinstance(event, dict) for event in access_events):
        return _failure("access events contain a malformed event")
    joined = []
    for request in journal:
        request_id = request.get("request_id") if isinstance(request, dict) else None
        if not request_id:
            continue
        access = [
            event for event in access_events if event.get("request_id") == request_id
        ]
        waf = [event for event in waf_events if event.get("request_id") == request_id]
        if (
            len(access) == 1
            and len(waf) == 1
            and waf[0].get("signature_id") in intended_signatures
            and access[0].get("status") == request.get("status")
        ):
            joined.append((request, access[0], waf[0]))
    if len(joined) != 1:
        return _failure(
            "expected exactly one client, WAF, and access-event request-ID join"
        )
    request, _, event = joined[0]
    signature = event["signature_id"]
    action = event.get("action")
    configured = evidence["configuration"]["configured_actions"].get(signature)
    if configured != action:
        return _failure("observed and configured signature actions differ")
    status = request.get("status")
    common = {
        "request_id": request["request_id"],
        "signature_id": signature,
        "configuration_explanation": evidence["configuration"]["explanation"],
    }
    if action == "block" and status in BLOCKED_STATUSES:
        return {"result": "Yes", **common}
    if (
        action == "report"
        and isinstance(status, int)
        and SUCCESS_STATUS_MIN <= status < SUCCESS_STATUS_MAX
    ):
        remediation = evidence.get("remediation")
        if (
            isinstance(remediation, list)
            and remediation
            and all(isinstance(item, str) and item.strip() for item in remediation)
            and any(OWNED_PREFIX in item for item in remediation)
        ):
            return {"result": "No", **common, "remediation": remediation}
        return _failure("No requires nonempty route-specific remediation")
    return _failure("observed action and client status do not meet Yes or No criteria")


def main() -> int:
    """Send a private recipe or classify a sanitized evidence document."""
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    sender = subparsers.add_parser("send")
    sender.add_argument("--recipe", type=Path, required=True)
    sender.add_argument("--base-url", required=True)
    sender.add_argument("--journal", type=Path, required=True)
    qualifier = subparsers.add_parser("classify")
    qualifier.add_argument("--evidence", type=Path, required=True)
    qualifier.add_argument("--signature", action="append", required=True)
    args = parser.parse_args()
    if args.command == "send":
        result = send(load_recipe(args.recipe), args.base_url, args.journal)
        print(json.dumps(result, sort_keys=True))
        return 0
    result = classify(json.loads(args.evidence.read_text()), set(args.signature))
    print(json.dumps(result, sort_keys=True))
    return 0 if result["result"] in ("Yes", "No") else 1


if __name__ == "__main__":
    raise SystemExit(main())

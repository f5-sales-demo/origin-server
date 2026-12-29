#!/usr/bin/env python3
# ruff: noqa: EM101, EM102, TRY003
"""Configure an existing Azure VM with an isolated PHP2Shell origin fixture.

This tool does not provision or tag Azure resources. The caller must supply the
verified identity and tags of an existing, task-owned VM for the private receipt.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import subprocess
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

NAME = "php2shell-823"
IMAGE = "php@sha256:1650dcb528360aad05d6ed2f83cb403a2a39c31bd14552efd9a747b2207dea86"
FIXTURE_LABEL = "org.f5.demo.fixture"
FIXTURE_VALUE = NAME
HTTP_MARKER_BEGIN = "# BEGIN managed php2shell-823 log format"
HTTP_MARKER_END = "# END managed php2shell-823 log format"
ROUTE_MARKER_BEGIN = "    # BEGIN managed php2shell-823 route"
ROUTE_MARKER_END = "    # END managed php2shell-823 route"
EXPECTED_BODY = b"php2shell fixture ready\n"
EXPECTED_STATUS = 200
MAX_LABEL_LENGTH = 128
SESSION_PATH = "/tmp/php-sessions"  # noqa: S108 - isolated container path
DEFAULT_CONFIG = Path("/etc/nginx/sites-enabled/origin-server")

HTTP_BLOCK = """# BEGIN managed php2shell-823 log format
log_format php2shell_823 escape=json '{"time":"$time_iso8601",'
    '"request_id":"$http_x_request_id","status":$status,'
    '"method":"$request_method"}';
# END managed php2shell-823 log format

"""

ROUTE_BLOCK = """    # BEGIN managed php2shell-823 route
    location = /php2shell-823 {
        access_log /var/log/nginx/php2shell-823-access.jsonl php2shell_823;
        return 308 /php2shell-823/;
    }
    location /php2shell-823/ {
        access_log /var/log/nginx/php2shell-823-access.jsonl php2shell_823;
        proxy_pass http://127.0.0.1:18088/;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Request-ID $http_x_request_id;
        proxy_http_version 1.1;
    }
    # END managed php2shell-823 route

"""


def _marker_state(source: str) -> tuple[bool, bool]:
    """Reject partial, duplicated, or reversed managed blocks."""
    pairs = (
        (HTTP_MARKER_BEGIN, HTTP_MARKER_END),
        (ROUTE_MARKER_BEGIN, ROUTE_MARKER_END),
    )
    states = []
    for begin, end in pairs:
        begin_count = source.count(begin)
        end_count = source.count(end)
        if begin_count != end_count or begin_count > 1:
            raise ValueError("nginx managed markers are incomplete or duplicated")
        if begin_count and source.index(begin) > source.index(end):
            raise ValueError("nginx managed markers are reversed")
        states.append(bool(begin_count))
    if states[0] != states[1]:
        raise ValueError("nginx managed markers are incomplete")
    return states[0], states[1]


def _server_ranges(lines: list[str]) -> list[tuple[int, int]]:
    """Locate top-level server blocks in an nginx include file."""
    ranges = []
    depth = 0
    start = None
    for index, line in enumerate(lines):
        clean = line.split("#", 1)[0]
        if depth == 0 and re.match(r"^\s*server\s*{\s*$", clean):
            start = index
        depth += clean.count("{") - clean.count("}")
        if depth < 0:
            raise ValueError("nginx block braces are unbalanced")
        if start is not None and depth == 0:
            ranges.append((start, index + 1))
            start = None
    if depth or start is not None:
        raise ValueError("nginx block braces are unbalanced")
    return ranges


def install_nginx_text(source: str) -> str:
    """Insert one route in the sole port-80 server with an exact fallback."""
    installed, _ = _marker_state(source)
    if installed:
        return source
    lines = source.splitlines(keepends=True)
    candidates: list[int] = []
    fallback = re.compile(r"^\s*location\s+/\s*{\s*return\s+404;\s*}\s*$")
    listener = re.compile(r"^\s*listen\s+(?:[^;]*:)?80(?:\s|;)")
    for start, end in _server_ranges(lines):
        block = lines[start:end]
        if not any(listener.match(line.split("#", 1)[0]) for line in block):
            continue
        candidates.extend(
            start + offset
            for offset, line in enumerate(block)
            if fallback.match(line.split("#", 1)[0])
        )
    if len(candidates) != 1:
        raise ValueError("expected exactly one port-80 fallback location")
    insert_at = candidates[0]
    lines.insert(insert_at, ROUTE_BLOCK)
    return HTTP_BLOCK + "".join(lines)


def _remove_block(source: str, begin: str, end: str) -> str:
    start = source.index(begin)
    finish = source.index(end, start) + len(end)
    if finish < len(source) and source[finish] == "\n":
        finish += 1
    if finish < len(source) and source[finish] == "\n":
        finish += 1
    return source[:start] + source[finish:]


def remove_nginx_text(source: str) -> str:
    """Remove only a complete managed fixture configuration."""
    installed, _ = _marker_state(source)
    if not installed:
        return source
    without_route = _remove_block(source, ROUTE_MARKER_BEGIN, ROUTE_MARKER_END)
    return _remove_block(without_route, HTTP_MARKER_BEGIN, HTTP_MARKER_END)


def _label_value(value: str, field: str) -> str:
    if (
        not value
        or len(value) > MAX_LABEL_LENGTH
        or not re.fullmatch(r"[A-Za-z0-9_.:@+-]+", value)
    ):
        raise ValueError(f"invalid {field}")
    return value


def _expiry(value: str) -> str:
    try:
        parsed = datetime.datetime.fromisoformat(value)
    except ValueError as error:
        raise ValueError("expiry must be an ISO-8601 timestamp") from error
    if parsed.tzinfo is None:
        raise ValueError("expiry must include a timezone")
    return value


def container_command(owner: str, expires: str) -> list[str]:
    """Return the immutable, resource-bounded Docker fixture command."""
    owner = _label_value(owner, "owner")
    expires = _expiry(expires)
    index = "PD9waHAKaGVhZGVyKCdDb250ZW50LVR5cGU6IHRleHQvcGxhaW4nKTsKZWNobyAicGhwMnNoZWxsIGZpeHR1cmUgcmVhZHlcbiI7Cg=="
    startup = (
        "set -eu; mkdir -p /tmp/php-sessions; chmod 1733 /tmp/php-sessions; "
        "printf '%s\\n' 'memory_limit=128M' 'session.save_handler=files' "
        "'session.save_path=\"/tmp/php-sessions\"' "
        "'session.upload_progress.enabled=On' 'session.sid_length=26' "
        "> /usr/local/etc/php/conf.d/php2shell-823.ini; "
        f"printf '%s' '{index}' | base64 -d > /var/www/html/index.php; "
        "exec apache2-foreground"
    )
    return [
        "/usr/bin/docker",
        "run",
        "--detach",
        "--name",
        NAME,
        "--label",
        f"{FIXTURE_LABEL}={FIXTURE_VALUE}",
        "--label",
        "org.f5.demo.issue=823",
        "--label",
        "org.f5.demo.owner=" + owner,
        "--label",
        "org.f5.demo.expires=" + expires,
        "--publish",
        "127.0.0.1:18088:80",
        "--memory",
        "512m",
        "--cpus",
        "1",
        IMAGE,
        "/bin/sh",
        "-ec",
        startup,
    ]


def require_owned_container(container: dict[str, Any]) -> None:
    """Authorize fixture operations from a dedicated ownership label, not a name."""
    labels = container.get("Config", {}).get("Labels") or {}
    if labels.get(FIXTURE_LABEL) != FIXTURE_VALUE:
        raise ValueError("container is not owned by the php2shell-823 fixture")


def _run(command: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 -- fixed tools and validated task-owned arguments
        command,
        capture_output=True,
        text=True,
        check=True,
        timeout=timeout,
    )


def inspect_container() -> dict[str, Any] | None:
    """Read the exact named container, returning None only when it is absent."""
    result = subprocess.run(  # noqa: S603 -- exact task-owned container lookup
        ["/usr/bin/docker", "inspect", NAME],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    if result.returncode:
        combined = (result.stdout + result.stderr).lower()
        if "no such" in combined:
            return None
        raise RuntimeError("docker inspect failed without proving absence")
    document = json.loads(result.stdout)
    if len(document) != 1 or document[0].get("Name") != "/" + NAME:
        raise ValueError("docker inspect returned an unexpected container")
    return document[0]


def _write_config(config: Path, content: str) -> None:
    """Atomically replace config while preserving its mode and ownership."""
    metadata = config.stat()
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".php2shell-823-", dir=config.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
            os.fchmod(stream.fileno(), metadata.st_mode)
            os.fchown(stream.fileno(), metadata.st_uid, metadata.st_gid)
        temporary.replace(config)
    finally:
        if temporary.exists():
            temporary.unlink()


def _change_nginx(config: Path, transform: Any) -> bool:
    """Validate and reload one atomic change, restoring the original on failure."""
    original = config.read_text()
    updated = transform(original)
    if updated == original:
        return False
    _write_config(config, updated)
    try:
        _run(["/usr/sbin/nginx", "-t"])
        _run(["/usr/bin/systemctl", "reload", "nginx"])
    except (OSError, subprocess.SubprocessError):
        _write_config(config, original)
        _run(["/usr/sbin/nginx", "-t"])
        _run(["/usr/bin/systemctl", "reload", "nginx"])
        raise
    return True


def _container_contract(container: dict[str, Any]) -> None:
    require_owned_container(container)
    if container.get("Config", {}).get("Image") != IMAGE:
        raise ValueError("owned container image does not match the pinned digest")
    bindings = container.get("HostConfig", {}).get("PortBindings", {}).get("80/tcp")
    if bindings != [{"HostIp": "127.0.0.1", "HostPort": "18088"}]:
        raise ValueError("owned container is not bound exclusively to loopback")
    if not container.get("State", {}).get("Running"):
        raise ValueError("owned container is not running")


def verify(config: Path = DEFAULT_CONFIG) -> dict[str, Any]:
    """Verify container, PHP, Apache, nginx, and exact benign response contracts."""
    container = inspect_container()
    if container is None:
        raise ValueError("owned container is absent")
    _container_contract(container)
    source = config.read_text()
    installed, _ = _marker_state(source)
    if not installed or install_nginx_text(source) != source:
        raise ValueError("managed nginx route is not installed exactly once")
    _run(["/usr/sbin/nginx", "-t"])
    prerequisites = _run(
        [
            "/usr/bin/docker",
            "exec",
            NAME,
            "php",
            "-r",
            "echo json_encode([PHP_VERSION,ini_get('memory_limit'),ini_get('session.save_handler'),ini_get('session.save_path'),ini_get('session.upload_progress.enabled'),ini_get('session.sid_length')]);",
        ]
    )
    values = json.loads(prerequisites.stdout)
    if values[1:] != ["128M", "files", SESSION_PATH, "1", "26"]:
        raise ValueError("PHP session prerequisites do not match the fixture contract")
    modules = _run(["/usr/bin/docker", "exec", NAME, "apache2ctl", "-M"]).stdout
    if "mpm_prefork_module" not in modules or "php_module" not in modules:
        raise ValueError("Apache prefork mod_php prerequisites are absent")
    request = urllib.request.Request(
        "http://127.0.0.1/php2shell-823/",
        headers={"X-Request-ID": "fixture-verification"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310 -- fixed loopback URL
        body = response.read(len(EXPECTED_BODY) + 1)
        status = response.status
    if status != EXPECTED_STATUS or body != EXPECTED_BODY:
        raise ValueError("fixture route did not return the exact benign response")
    return {
        "fixture": NAME,
        "verified": True,
        "image": IMAGE,
        "loopback_port": 18088,
        "route": "/php2shell-823/",
        "php_version": values[0],
    }


def install(config: Path, owner: str, expires: str) -> dict[str, Any]:
    """Create the owned container, then expose it through a rollback-safe route."""
    existing = inspect_container()
    created = existing is None
    if existing is not None:
        _container_contract(existing)
    else:
        _run(container_command(owner, expires), timeout=120)
    try:
        _change_nginx(config, install_nginx_text)
        return verify(config)
    except Exception:
        if created:
            subprocess.run(  # noqa: S603 -- this invocation created the owned container
                ["/usr/bin/docker", "rm", "--force", NAME],
                capture_output=True,
                check=False,
                timeout=30,
            )
        raise


def remove(config: Path) -> dict[str, Any]:
    """Remove only the managed route and an explicitly owned container."""
    container = inspect_container()
    if container is not None:
        require_owned_container(container)
    _change_nginx(config, remove_nginx_text)
    if container is not None:
        _run(["/usr/bin/docker", "rm", "--force", NAME])
    if inspect_container() is not None:
        raise RuntimeError("owned container still exists after removal")
    if _marker_state(config.read_text())[0]:
        raise RuntimeError("managed nginx route still exists after removal")
    return {"fixture": NAME, "removed": True}


def _metadata(args: argparse.Namespace) -> dict[str, Any]:
    tags = json.loads(args.resource_tags)
    if not isinstance(tags, dict) or not tags:
        raise ValueError("resource tags must be a nonempty JSON object")
    required = (
        args.azure_identity,
        args.azure_subscription,
        args.resource_group,
        args.vm,
        args.owner,
    )
    if any(not value for value in required):
        raise ValueError(
            "Azure deployment identity and ownership metadata are required"
        )
    return {
        "azure_identity": args.azure_identity,
        "azure_subscription": args.azure_subscription,
        "resource_group": args.resource_group,
        "vm": args.vm,
        "resource_tags": tags,
        "owner": args.owner,
        "expires": _expiry(args.expires),
    }


def _write_receipt(path: Path | None, receipt: dict[str, Any]) -> None:
    if path is None:
        return
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    temporary = path.with_name("." + path.name + ".tmp")
    temporary.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    temporary.chmod(0o600)
    temporary.replace(path)


def install_recorded(
    config: Path,
    owner: str,
    expires: str,
    metadata: dict[str, Any],
    receipt_path: Path,
) -> dict[str, Any]:
    """Record existing-VM ownership before making any fixture change."""
    started = {
        **metadata,
        "fixture": NAME,
        "state": "installing",
        "recorded_at": datetime.datetime.now(datetime.UTC).isoformat(),
    }
    _write_receipt(receipt_path, started)
    try:
        result = install(config, owner, expires)
    except Exception as error:
        failed = {
            **started,
            "state": "failed",
            "failure_type": type(error).__name__,
            "recorded_at": datetime.datetime.now(datetime.UTC).isoformat(),
        }
        _write_receipt(receipt_path, failed)
        raise
    completed = {
        **started,
        **result,
        "state": "installed",
        "recorded_at": datetime.datetime.now(datetime.UTC).isoformat(),
    }
    _write_receipt(receipt_path, completed)
    return completed


def main() -> int:
    """Run one fixture lifecycle command and emit its sanitized receipt."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("install", "verify", "remove"))
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--receipt", type=Path)
    parser.add_argument("--owner", default="")
    parser.add_argument("--expires", default="")
    parser.add_argument("--azure-identity", default="")
    parser.add_argument("--azure-subscription", default="")
    parser.add_argument("--resource-group", default="")
    parser.add_argument("--vm", default="")
    parser.add_argument("--resource-tags", default="{}")
    args = parser.parse_args()
    metadata: dict[str, Any] = {}
    if args.command == "install":
        if args.receipt is None:
            raise ValueError("install requires a private --receipt path")
        metadata = _metadata(args)
        receipt = install_recorded(
            args.config,
            args.owner,
            args.expires,
            metadata,
            args.receipt,
        )
    elif args.command == "verify":
        result = verify(args.config)
        receipt = {
            **result,
            "recorded_at": datetime.datetime.now(datetime.UTC).isoformat(),
        }
        _write_receipt(args.receipt, receipt)
    else:
        result = remove(args.config)
        receipt = {
            **result,
            "recorded_at": datetime.datetime.now(datetime.UTC).isoformat(),
        }
        _write_receipt(args.receipt, receipt)
    print(json.dumps(receipt, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

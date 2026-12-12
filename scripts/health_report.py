#!/usr/bin/env python3
"""Publish observed origin application health for the /health endpoint.

The previous body named every application in a constant, so a stopped or
crash-looping family still reported healthy. This derives the published report
from a local probe of each application's first declared port, keeps the field
names existing consumers read, and writes the file nginx serves.
"""

import argparse
import json
import os
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path

DEFAULT_MANIFEST = Path("/opt/origin-server/applications.json")
DEFAULT_OUTPUT = Path("/var/www/html/health.json")
PROBE_TIMEOUT_SECONDS = 2.0
SERVER_ERROR_STATUS = 500


def application_ports(manifest: dict) -> dict[str, int]:
    """Map each published application to the first port it declares.

    Args:
        manifest: Parsed applications manifest.

    Returns:
        Application identifier to local probe port.

    Raises:
        ValueError: If an application declares no port.
    """
    ports: dict[str, int] = {}
    for application in manifest["applications"]:
        declared = application["ports"]
        if not declared:
            message = "application declares no port: " + application["id"]
            raise ValueError(message)
        ports[application["id"]] = int(declared[0])
    return ports


def port_is_serving(
    port: int, host: str = "127.0.0.1", timeout: float = PROBE_TIMEOUT_SECONDS
) -> bool:
    """Report whether a local HTTP listener answers with a non-failure status.

    Args:
        port: Local TCP port to request.
        host: Probe address, loopback by default.
        timeout: Per-request timeout in seconds.

    Returns:
        True when the listener answers below 500, or False when it does not.
    """
    request = urllib.request.Request(f"http://{host}:{port}/", method="GET")
    try:
        with urllib.request.urlopen(  # noqa: S310 - loopback HTTP only
            request, timeout=timeout
        ) as response:
            return response.status < SERVER_ERROR_STATUS
    except urllib.error.HTTPError as error:
        return error.code < SERVER_ERROR_STATUS
    except (urllib.error.URLError, TimeoutError, OSError):
        return False


def build_report(
    ports: dict[str, int],
    serving: Callable[[int], bool] = port_is_serving,
    now: Callable[[], float] = time.time,
) -> dict[str, object]:
    """Derive the published report from observed application state.

    Args:
        ports: Application identifier to local probe port.
        serving: Predicate used to probe one port.
        now: Clock returning epoch seconds.

    Returns:
        Report carrying the existing fields plus per-application state.
    """
    healthy = [name for name, port in ports.items() if serving(port)]
    unhealthy = [name for name in ports if name not in healthy]
    return {
        "status": "healthy" if not unhealthy else "degraded",
        "component": "origin-server",
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now())),
        "applications": list(ports),
        "applications_healthy": healthy,
        "applications_unhealthy": unhealthy,
    }


def publish(report: dict[str, object], output: Path) -> None:
    """Replace the published report atomically so nginx never serves a partial file.

    Args:
        report: Report to serialize.
        output: Destination path served by nginx.
    """
    output.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".health-", dir=output.parent)
    try:
        with os.fdopen(descriptor, "w") as stream:
            json.dump(report, stream, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        Path(temporary).chmod(0o644)
        Path(temporary).replace(output)
    finally:
        Path(temporary).unlink(missing_ok=True)


def main() -> int:
    """Write one health report and print it.

    Returns:
        Process exit status.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text())
    report = build_report(application_ports(manifest))
    publish(report, args.output)
    print(json.dumps(report, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

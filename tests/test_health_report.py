"""Guard the published health contract that demos, monitors, and smoke tests read."""

import importlib.util
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from tests.origin_test_support import ensure, ensure_equal, expect_error

SPEC = importlib.util.spec_from_file_location(
    "health_report", Path(__file__).parents[1] / "scripts/health_report.py"
)
if SPEC is None or SPEC.loader is None:
    MESSAGE = "Health report module is unavailable"  # pylint: disable=invalid-name
    raise RuntimeError(MESSAGE)
REPORT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REPORT)

RENDER_SPEC = importlib.util.spec_from_file_location(
    "render_origin", Path(__file__).resolve().parents[1] / "scripts/render_origin.py"
)
if RENDER_SPEC is None or RENDER_SPEC.loader is None:
    MESSAGE = "Render module is unavailable"  # pylint: disable=invalid-name
    raise RuntimeError(MESSAGE)
RENDER = importlib.util.module_from_spec(RENDER_SPEC)
RENDER_SPEC.loader.exec_module(RENDER)

MANIFEST = {
    "applications": [
        {"id": "juice-shop", "prefix": "/juice-shop/", "ports": [3001, 3002]},
        {"id": "csd-demo", "prefix": "/csd-demo/", "ports": [5001, 5002]},
        {"id": "crapi", "prefix": "/crapi/", "ports": [18888]},
    ]
}


class RenderedSiteTests(unittest.TestCase):
    """Keep the generated nginx site pointing at the published report."""

    def test_site_serves_the_generated_health_file_once(self) -> None:
        """The route is the file alias, with no unrendered template braces."""
        files = {
            item["path"]: item["content"]
            for item in RENDER.render(Path(__file__).resolve().parents[1])
        }
        site = files["/etc/nginx/sites-available/origin-server"]
        ensure(
            "location = /health { alias /var/www/html/health.json;" in site,
            "health must be served from the generated file",
        )
        ensure("{{" not in site, "template braces must be rendered")
        ensure_equal(site.count("location = /health"), 1)


class HealthyHandler(BaseHTTPRequestHandler):
    """Answer every probe with a 200 so the listener counts as serving."""

    def do_GET(self) -> None:  # pylint: disable=invalid-name
        """Serve an empty 200 response."""
        self.send_response(200)
        self.end_headers()

    def log_message(self, *_args: object) -> None:
        """Keep probe traffic out of the test output."""


class ApplicationPortTests(unittest.TestCase):
    """Keep the probe surface derived from the manifest, not hard-coded."""

    def test_first_declared_port_per_application(self) -> None:
        """Each application is probed on its first declared port."""
        ports = REPORT.application_ports(MANIFEST)
        ensure_equal(ports, {"juice-shop": 3001, "csd-demo": 5001, "crapi": 18888})

    def test_application_without_port_is_rejected(self) -> None:
        """A manifest entry without a port cannot be probed."""
        broken = {"applications": [{"id": "ghost", "ports": []}]}
        with expect_error(ValueError, pattern="ghost"):
            REPORT.application_ports(broken)


class ReportTests(unittest.TestCase):
    """Report observed state instead of asserting a constant."""

    def test_all_applications_serving_reports_healthy(self) -> None:
        """A fully serving origin keeps the historical healthy contract."""
        report = REPORT.build_report(
            {"juice-shop": 3001, "csd-demo": 5001},
            serving=lambda _port: True,
            now=lambda: 1765470000,
        )
        ensure_equal(report["status"], "healthy")
        ensure_equal(report["component"], "origin-server")
        ensure_equal(report["applications"], ["juice-shop", "csd-demo"])
        ensure_equal(report["applications_healthy"], ["juice-shop", "csd-demo"])
        ensure_equal(report["applications_unhealthy"], [])
        ensure_equal(report["checked_at"], "2025-12-11T16:20:00Z")

    def test_stopped_application_degrades_status_and_keeps_compatibility(self) -> None:
        """A stopped family degrades status while every name stays published."""
        report = REPORT.build_report(
            {"juice-shop": 3001, "csd-demo": 5001},
            serving=lambda port: port == 3001,
            now=lambda: 0,
        )
        ensure_equal(report["status"], "degraded")
        ensure_equal(report["applications"], ["juice-shop", "csd-demo"])
        ensure_equal(report["applications_healthy"], ["juice-shop"])
        ensure_equal(report["applications_unhealthy"], ["csd-demo"])

    def test_every_application_probed_once(self) -> None:
        """Probing covers each application exactly once."""
        probed: list[int] = []

        def serving(port: int) -> bool:
            probed.append(port)
            return True

        REPORT.build_report({"a": 1, "b": 2, "c": 3}, serving=serving, now=lambda: 0)
        ensure_equal(sorted(probed), [1, 2, 3])


class PublishAndProbeTests(unittest.TestCase):
    """Exercise the file contract and the live probe path."""

    def test_publish_replaces_file_atomically(self) -> None:
        """The published file is compact JSON with no temporary leftovers."""
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "health.json"
            output.write_text('{"stale":true}')
            REPORT.publish({"status": "healthy", "applications": ["a"]}, output)
            written = output.read_text()
            ensure('"status":"healthy"' in written, "compact separators are required")
            ensure_equal(json.loads(written)["applications"], ["a"])
            ensure_equal(
                [entry.name for entry in Path(directory).iterdir()],
                ["health.json"],
            )

    def test_probe_reports_live_and_closed_listeners(self) -> None:
        """A serving listener is healthy and a closed port is not."""
        server = ThreadingHTTPServer(("127.0.0.1", 0), HealthyHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            ensure(REPORT.port_is_serving(server.server_address[1]), "live port")
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
        ensure(
            not REPORT.port_is_serving(server.server_address[1]),
            "closed port must not report serving",
        )


if __name__ == "__main__":
    unittest.main()

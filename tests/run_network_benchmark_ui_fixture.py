#!/usr/bin/env python3
"""Optional UI check: real dashboard button; local-only browser + mock traffic + temporary DB.

Requires Playwright for Python and a local Chromium executable. This fixture
does not exercise Apple's real networkQuality binary or generate internet traffic.
"""
import json
import os
from pathlib import Path
import shutil
import tempfile
import threading
from unittest import mock
from urllib.parse import urlsplit

from test_network_benchmark_outcome import ROOT, fixture_cli_result, server


def main():
    from playwright.sync_api import sync_playwright
    # Use a provisioned Playwright shell, an explicit binary, or system Chromium.
    executable = os.environ.get("ORBIT_FIXTURE_CHROMIUM")
    if not executable and not os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
        executable = shutil.which("chromium") or shutil.which("google-chrome")
    with tempfile.TemporaryDirectory(prefix="orbit-benchmark-ui-") as tmp:
        home = Path(tmp)
        writable = [False]

        def run_fixture(cmd, timeout=None):
            if cmd[1:] != ["--network-quality", "--confirm", "--json"]:
                raise AssertionError("Unexpected dashboard subprocess")
            return fixture_cli_result(home, writable=writable[0])

        with mock.patch.object(server, "collect_live_snapshot", return_value={}), \
                mock.patch.object(server, "_run_cmd", side_effect=run_fixture):
            httpd, _ = server.create_server(port=0, db_path=str(home / "fixture.db"),
                                            emergency_file=str(home / "emergency"),
                                            index_html_path=str(ROOT / "src/orbit_ui/index.html"))
            thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
            thread.start()
            try:
                host, port = httpd.server_address[:2]
                base = "http://{}:{}/".format(host, port)
                with sync_playwright() as pw:
                    browser = pw.chromium.launch(executable_path=executable, headless=True,
                                                 args=["--disable-background-networking"])
                    context = browser.new_context(service_workers="block")
                    context.route("**/*", lambda r: r.continue_() if r.request.url.startswith(base)
                                  else r.abort())
                    page = context.new_page()
                    page.goto(base)
                    for enabled in (False, True):
                        writable[0] = enabled
                        page.locator("#btn-run-nq").click(timeout=6000)
                        with page.expect_response(lambda resp: urlsplit(resp.url).path ==
                                                  "/api/action/network-quality"):
                            page.locator("#modal-ok").click(timeout=6000)
                        page.wait_for_function(
                            "() => document.getElementById('toast').textContent && "
                            "!document.getElementById('toast').textContent.startsWith('Running')",
                            timeout=6000)
                        message = page.locator("#toast").text_content()
                        print(json.dumps({"fixture": "mocked measure / actual UI",
                                          "database": "writable" if enabled else "read-only",
                                          "toast": message}), flush=True)
                        wanted = "Benchmark complete. Result saved." if enabled else "Benchmark measured, but the result was not saved."
                        if message != wanted:
                            raise AssertionError("Dashboard did not distinguish a committed result")
                    browser.close()
            finally:
                httpd.shutdown()
                thread.join(5)
                httpd.server_close()


if __name__ == "__main__":
    main()

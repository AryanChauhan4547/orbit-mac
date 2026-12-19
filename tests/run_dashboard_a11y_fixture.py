#!/usr/bin/env python3
"""Optional offline Chromium keyboard/AX check with an inert synthetic snapshot.

Requires Playwright for Python and an existing Chromium binary. Set
ORBIT_FIXTURE_CHROMIUM when Chromium is not on PATH. This tests neither a real
Mac nor a real screen reader and does not count as a release acceptance round.
"""
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sys_optimizer.dashboard import generate_dashboard_html


def need(condition, message):
    if not condition:
        raise AssertionError(message)


def check_process_sort(page, ax_node):
    tab = page.locator('button[data-tab="processes"]')
    tab.focus()
    page.keyboard.press("Enter")
    panel = page.locator("#panel-processes")
    need(panel.is_visible(), "keyboard did not open Running Apps")
    headers = panel.locator("th[data-sort]")
    sort_buttons = headers.locator("button")
    row_names = panel.locator("#all-procs-body tr td:first-child")
    first = ["Fixture memory-heavy", "Fixture CPU-heavy"]

    def check_sort(key, direction, expected):
        active = headers.evaluate_all(
            "els => els.filter(e => e.hasAttribute('aria-sort'))"
            ".map(e => [e.dataset.sort, e.getAttribute('aria-sort')])")
        need(active == [[key, direction]], f"unexpected current sort: {active}")
        need(row_names.all_text_contents() == expected, "process rows not sorted as announced")

    check_sort("phys_footprint_mb", "descending", first)
    panel.locator("#proc-filter").focus()
    need(sort_buttons.count() == headers.count() == 8, "missing process sort controls")
    for pos in range(sort_buttons.count()):
        page.keyboard.press("Tab")
        need(sort_buttons.nth(pos).evaluate("e => document.activeElement === e"),
             f"sort button {pos + 1} skipped in keyboard navigation")
    cpu_header = '#panel-processes th[data-sort="cpu_pct"]'
    cpu_selector = cpu_header + " button"
    cpu = page.locator(cpu_selector)
    header = ax_node(cpu_header)
    node = ax_node(cpu_selector)
    props = {p["name"]: p["value"]["value"] for p in node.get("properties", [])}
    need(header["role"]["value"] == "columnheader", "CPU label lost its column header role")
    need(node["role"]["value"] == "button" and node["name"]["value"] == "CPU %"
         and props.get("focusable") is True and props.get("focused") is True,
         "focused CPU sort button not exposed in Chromium accessibility tree")
    page.keyboard.press("Enter")
    check_sort("cpu_pct", "descending", list(reversed(first)))
    need(cpu.evaluate("e => document.activeElement === e"), "Enter lost focus after rendering rows")
    page.keyboard.press("Space")
    check_sort("cpu_pct", "ascending", first)
    need(cpu.evaluate("e => document.activeElement === e"), "Space lost focus after rendering rows")
    # The header padding remains a pointer affordance as before.
    page.locator(cpu_header).click(position={"x": 3, "y": 3})
    check_sort("cpu_pct", "descending", list(reversed(first)))


def main():
    from playwright.sync_api import sync_playwright

    executable = os.environ.get("ORBIT_FIXTURE_CHROMIUM")
    if not executable and not os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
        executable = shutil.which("chromium") or shutil.which("google-chrome")
    html = generate_dashboard_html({
        "health_score": {"total": 85, "grade": "A", "categories": {}},
        "telemetry": {"memory": {}, "disk": {}, "cpu": {}, "power": {}, "sysload": {}},
        "processes": {"top_coalitions": [
            {"name": "Fixture memory-heavy", "category": "fixture", "procs": 1,
             "phys_footprint_mb": 1800, "rss_mb": 1600, "cpu_pct": 5},
            {"name": "Fixture CPU-heavy", "category": "fixture", "procs": 1,
             "phys_footprint_mb": 400, "rss_mb": 360, "cpu_pct": 85},
        ]},
    }, history_data={"telemetry": [], "cleanup_events": []})
    with tempfile.TemporaryDirectory(prefix="orbit-a11y-fixture-") as temporary:
        # Isolated browser profile; block network and service workers. There
        # are no real user data, OS process actions, or server connections.
        # Do not pass account, runner, or service credentials to the browser.
        env = {"HOME": temporary, "TMPDIR": temporary,
               "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
        path = Path(temporary) / "dashboard.html"
        path.write_text(html, encoding="utf-8")
        url = path.as_uri()
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=executable, headless=True,
                                         args=["--disable-background-networking"], env=env)
            try:
                context = browser.new_context(offline=True, service_workers="block")
                try:
                    context.route("**/*", lambda route: route.continue_()
                                  if route.request.url == url else route.abort())
                    page = context.new_page()
                    errors = []
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    page.goto(url, wait_until="load")
                    client = context.new_cdp_session(page)

                    def ax_node(selector):
                        doc = client.send("DOM.getDocument")
                        node = client.send("DOM.querySelector", {
                            "nodeId": doc["root"]["nodeId"], "selector": selector,
                        })["nodeId"]
                        need(node != 0, f"missing fixture element: {selector}")
                        nodes = client.send("Accessibility.getPartialAXTree", {
                            "nodeId": node, "fetchRelatives": False,
                        })["nodes"]
                        need(nodes and not nodes[0].get("ignored"), "element missing from AX tree")
                        return nodes[0]

                    def pressed(selector):
                        node = ax_node(selector)
                        need(node["role"]["value"] == "button", "not a native button")
                        props = {x["name"]: x["value"]["value"] for x in node.get("properties", [])}
                        return props.get("pressed")

                    home = page.locator('button[data-tab="overview"]')
                    cpu = page.locator('button[data-tab="resources"]')
                    need(pressed('button[data-tab="overview"]') == "true", "initial Home AX state")
                    need(pressed('button[data-tab="resources"]') == "false", "initial CPU AX state")
                    home.focus()
                    page.keyboard.press("Tab")
                    need(cpu.evaluate("e => document.activeElement === e"), "Tab did not focus next button")
                    page.keyboard.press("Enter")
                    need(pressed('button[data-tab="resources"]') == "true", "Enter did not set AX state")
                    need(pressed('button[data-tab="overview"]') == "false", "Home still pressed after Enter")
                    need(page.locator("#panel-resources").evaluate("e => e.classList.contains('active')"),
                         "Enter did not open resources panel")
                    page.keyboard.press("Shift+Tab")
                    need(home.evaluate("e => document.activeElement === e"), "Shift+Tab did not focus Home")
                    page.keyboard.press("Space")
                    need(pressed('button[data-tab="overview"]') == "true", "Space did not set Home AX state")
                    need(pressed('button[data-tab="resources"]') == "false", "CPU still pressed after Space")
                    need(page.locator("#panel-overview").evaluate("e => e.classList.contains('active')"),
                         "Space did not reopen Home")
                    check_process_sort(page, ax_node)
                    need(not errors, "dashboard JavaScript error: " + "; ".join(errors))
                    print(json.dumps({"result": "synthetic offline navigation and sorting passed",
                                      "mac_verified": False, "screen_reader_verified": False,
                                      "acceptance_rounds": 0}))
                finally:
                    context.close()
            finally:
                browser.close()


if __name__ == "__main__":
    main()

"""Static accessibility contracts for the generated synthetic dashboard."""
from html.parser import HTMLParser
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sys_optimizer.dashboard import generate_dashboard_html


class _Markup(HTMLParser):
    def __init__(self):
        super().__init__()
        self.buttons = []
        self.ids = set()
        self.sort_headers = []
        self._sort_buttons = None

    def handle_starttag(self, tag, attrs):
        item = dict(attrs)
        if "id" in item:
            self.ids.add(item["id"])
        if tag == "th" and "data-sort" in item:
            self._sort_buttons = []
            self.sort_headers.append((item, self._sort_buttons))
        if tag == "button":
            if "tab" in item.get("class", "").split():
                self.buttons.append(item)
            if self._sort_buttons is not None:
                self._sort_buttons.append(item)

    def handle_endtag(self, tag):
        if tag == "th":
            self._sort_buttons = None


class DashboardNavigationContract(unittest.TestCase):
    def setUp(self):
        self.html = generate_dashboard_html({
            "health_score": {"total": 85, "grade": "A", "categories": {}},
            "telemetry": {"memory": {}, "disk": {}, "cpu": {}, "power": {}, "sysload": {}},
        }, history_data={"telemetry": [], "cleanup_events": []})
        self.doc = _Markup()
        self.doc.feed(self.html)

    def test_navigation_has_one_initial_pressed_state_and_valid_panels(self):
        buttons = self.doc.buttons
        self.assertGreater(len(buttons), 1)
        self.assertEqual(sum(b.get("aria-pressed") == "true" for b in buttons), 1)
        self.assertEqual(sum("active" in b.get("class", "").split() for b in buttons), 1)
        seen = set()
        for button in buttons:
            with self.subTest(tab=button.get("data-tab")):
                name = button["data-tab"]
                self.assertNotIn(name, seen)
                seen.add(name)
                self.assertEqual(button["aria-controls"], "panel-" + name)
                self.assertIn(button["aria-controls"], self.doc.ids)
                self.assertEqual(button["aria-pressed"],
                                 "true" if "active" in button["class"].split() else "false")
                self.assertNotIn("role", button)  # preserve native button behavior

    def test_selection_updates_valid_button_state_not_selected_on_button(self):
        self.assertIn('x.setAttribute("aria-pressed", x === btn ? "true" : "false")', self.html)
        self.assertNotIn('x.setAttribute("aria-selected", x === btn', self.html)

    def test_process_sort_columns_have_native_controls_and_one_initial_sort(self):
        headers = self.doc.sort_headers
        self.assertGreater(len(headers), 1)
        self.assertEqual([(h["data-sort"], h["aria-sort"]) for h, _ in headers
                          if "aria-sort" in h], [("phys_footprint_mb", "descending")])
        for header, buttons in headers:
            with self.subTest(column=header["data-sort"]):
                self.assertEqual(header["scope"], "col")
                self.assertEqual(len(buttons), 1)
                self.assertEqual(buttons[0]["type"], "button")
                self.assertNotIn("role", buttons[0])
                self.assertNotIn("tabindex", buttons[0])
                self.assertNotIn("disabled", buttons[0])


if __name__ == "__main__":
    unittest.main()

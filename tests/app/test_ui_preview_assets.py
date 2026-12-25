"""Keep both standalone preview pages portable after asset moves."""

import re
import unittest
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

UI_ROOT = Path(__file__).resolve().parents[2] / "app" / "static" / "ui"
IMPORT = re.compile(r"""(?:\bfrom\s*|\bimport\s*\()['"]([^'"]+)['"]""")


class PageAssets(HTMLParser):
    def __init__(self):
        super().__init__()
        self.paths = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        key = {"link": "href", "script": "src"}.get(tag)
        if key and attributes.get(key):
            self.paths.append(attributes[key])


class PreviewAssetsTest(unittest.TestCase):
    def assert_local_file(self, origin, path):
        # Asset URLs may carry a cache-busting query string (e.g. ?v=...).
        raw = urlsplit(path).path
        if raw.startswith("/ui/"):
            target = (UI_ROOT / raw[4:]).resolve()
        else:
            target = (origin / raw).resolve()
        self.assertTrue(target.is_relative_to(UI_ROOT), path)
        self.assertTrue(target.is_file(), path)

    def test_entry_pages_reference_local_assets(self):
        for page in ("index.html", "chat/index.html", "welcome/index.html"):
            with self.subTest(page=page):
                assets = PageAssets()
                assets.feed((UI_ROOT / page).read_text(encoding="utf-8"))
                self.assertTrue(any(urlsplit(path).path.endswith(".mjs") for path in assets.paths))
                for path in assets.paths:
                    self.assert_local_file(UI_ROOT, path)

    def test_module_imports_resolve_after_reorganization(self):
        for module in UI_ROOT.rglob("*.mjs"):
            for path in IMPORT.findall(module.read_text(encoding="utf-8")):
                with self.subTest(module=module.name, path=path):
                    self.assert_local_file(module.parent, path)

    def test_both_theme_icon_assets_are_present(self):
        for theme in ("light", "dark"):
            self.assert_local_file(UI_ROOT, f"assets/mark-{theme}.svg")

    def test_welcome_assets_are_present(self):
        for path in ("welcome/index.html", "welcome/welcome.css", "welcome/welcome.mjs"):
            self.assert_local_file(UI_ROOT, path)

    def test_archive_assets_are_present(self):
        for path in ("workbench.html", "workbench/workbench.css", "workbench/workbench.mjs"):
            self.assert_local_file(UI_ROOT, path)
    def test_s2_guided_intake_assets_are_present(self):
        for path in ("chat/guided.css", "chat/guided-intake.mjs"):
            self.assert_local_file(UI_ROOT, path)
        page = (UI_ROOT / "chat/index.html").read_text(encoding="utf-8")
        self.assertNotIn('src="chat/guided-intake.mjs', page)

    def test_s3_event_console_assets_are_present(self):
        for path in ("chat/events.css", "chat/event-console.mjs"):
            self.assert_local_file(UI_ROOT, path)
        page = (UI_ROOT / "chat/index.html").read_text(encoding="utf-8")
        boot = (UI_ROOT / "chat/chat-boot.mjs").read_text(encoding="utf-8")
        # Default Chat no longer pays for the legacy event console stylesheet;
        # the compatibility loader adds it only on the explicit legacy route.
        self.assertNotIn("events.css", page)
        self.assertIn("events.css", boot)

    def test_route_activity_assets_are_present(self):
        for path in ("chat/route-activity.css", "chat/route-activity.mjs"):
            self.assert_local_file(UI_ROOT, path)
        page = (UI_ROOT / "chat/index.html").read_text(encoding="utf-8")
        boot = (UI_ROOT / "chat/chat-boot.mjs").read_text(encoding="utf-8")
        source = (UI_ROOT / "chat/route-activity.mjs").read_text(encoding="utf-8")
        # The legacy monitor is loaded only by the compatibility route in boot.
        self.assertIn("chat-boot.mjs", page)
        self.assertNotIn("chat-app.mjs", page)
        self.assertIn("route-activity.mjs", boot)
        self.assertIn("Route A", source)
        self.assertNotIn("stack-overflow", source)
        self.assertNotIn("ContractV1", source)
        self.assertNotRegex(source, r"[\u4e00-\u9fff]")
        self.assertIn("state.logA.groups === 0", source)
        self.assertIn(":scope > .ra-muted", source)

    def test_general_chat_assets_are_present(self):
        for path in (
            "chat/chat-boot.mjs",
            "chat/chat-general.mjs",
            "chat/general.css",
        ):
            self.assert_local_file(UI_ROOT, path)
        page = (UI_ROOT / "chat/index.html").read_text(encoding="utf-8")
        boot = (UI_ROOT / "chat/chat-boot.mjs").read_text(encoding="utf-8")
        general = (UI_ROOT / "chat/chat-general.mjs").read_text(encoding="utf-8")
        self.assertIn("chat-boot.mjs", page)
        self.assertIn("chat/general.css", page)
        self.assertIn("chat/smooth.css", page)
        self.assertNotIn("shared/perf.mjs", page)
        self.assertNotIn("warp-enter.mjs", page)
        self.assertIn("chat-general.mjs", boot)
        self.assertIn("mode", boot)
        self.assertIn("legacy", boot)
        for marker in ("/api/github/status", "/api/assistant/key", "mountWorkspace"):
            self.assertIn(marker, general)
        for forbidden in ("innerHTML", "/api/tasks/probe", "/api/pipeline/live"):
            self.assertNotIn(forbidden, general)

    def test_chat_smooth_layer_and_vertical_repair_progress(self):
        smooth = (UI_ROOT / "chat" / "smooth.css").read_text(encoding="utf-8")
        progress = (UI_ROOT / "chat" / "chat-progress.mjs").read_text(encoding="utf-8")
        for marker in (
            "backdrop-filter: none !important",
            "content-visibility: auto",
            "contain-intrinsic-size: auto 4.5rem",
            "grid-template-columns: .72rem minmax(0, 1fr)",
            "milestone-ring",
            "clamp(11.5rem, 15.5vw, 14rem)",
        ):
            self.assertIn(marker, smooth)
        self.assertNotIn("::view-transition", smooth)
        general = (UI_ROOT / "chat" / "general.css").read_text(encoding="utf-8")
        for marker in (
            "height: 2.765rem",
            "grid-template-columns: 1.72rem minmax(0, 1fr)",
        ):
            self.assertIn(marker, general)
        self.assertNotIn("view-transition", general)
        self.assertIn("--milestone-progress", progress)

    def test_archive_page_does_not_mount_task_bridge(self):
        for path in ("workbench/archive-bridge.css", "workbench/archive-bridge.mjs"):
            self.assertFalse((UI_ROOT / path).exists())
        page = (UI_ROOT / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("archive-bridge.css", page)
        self.assertNotIn("archive-bridge.mjs", page)

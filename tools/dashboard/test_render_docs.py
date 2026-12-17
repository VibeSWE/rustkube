"""Offline source checks for the Tier 1 harness. Bun also checks the built Pages site."""
from __future__ import annotations

import pathlib
import re
import unittest
from urllib.parse import urljoin, urlsplit

DASHBOARD = pathlib.Path(__file__).resolve().parents[2] / "dashboard"
BASE = "/rustkube/"


def route(source: pathlib.Path) -> str:
    path = source.relative_to(DASHBOARD).with_suffix("")
    return BASE + (path.parent if path.name == "index" else path).as_posix() + "/"


class GuideTests(unittest.TestCase):
    def test_stable_guides_and_frontmatter(self) -> None:
        sources = list((DASHBOARD / "docs").rglob("*.md")) + list((DASHBOARD / "docs").rglob("*.mdx"))
        routes = {route(path) for path in sources}
        self.assertEqual(len(routes), len(sources), "duplicate guide route")
        for slug in ("", "quickstart/", "requirements/", "operations/", "recovery/"):
            self.assertIn(BASE + "docs/" + slug, routes)

        for source in sources:
            with self.subTest(source=source.name):
                text = source.read_text(encoding="utf-8")
                metadata, separator, body = text.partition("\n---\n")
                self.assertTrue(separator and metadata.startswith("---\n"))
                self.assertRegex(metadata, r"(?m)^title: \S")
                self.assertRegex(metadata, r"(?m)^description: \S")
                self.assertNotRegex(body, r"(?m)^# ", "Starlight supplies the page title")
                for href in re.findall(r"\]\(([^)\s]+)\)", body):
                    target = urlsplit(urljoin(route(source), href))
                    if not target.scheme and not target.netloc:
                        self.assertIn(target.path, routes | {BASE, BASE + "bench/"}, href)


if __name__ == "__main__":
    unittest.main()

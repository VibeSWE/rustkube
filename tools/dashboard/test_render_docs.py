#!/usr/bin/env python3
"""Unit tests for the docs renderer (stdlib unittest, no network)."""
from __future__ import annotations

import importlib.util
import json
import pathlib
import re
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("dashboard_render_docs", HERE / "render_docs.py")
assert _spec is not None and _spec.loader is not None
render_docs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(render_docs)


class InlineTests(unittest.TestCase):
    def test_escapes_html(self) -> None:
        self.assertEqual(render_docs.inline("<b> & x"), "&lt;b&gt; &amp; x")

    def test_code_span_is_escaped_and_not_formatted(self) -> None:
        self.assertEqual(
            render_docs.inline("use `*not italic*` here"), "use <code>*not italic*</code> here"
        )

    def test_emphasis_and_link(self) -> None:
        self.assertEqual(
            render_docs.inline("**bold** and *italic* and [docs](quickstart/)"),
            '<strong>bold</strong> and <em>italic</em> and <a href="quickstart/">docs</a>',
        )

    def test_underscores_inside_words_are_left_alone(self) -> None:
        self.assertEqual(render_docs.inline("rk_raft_store"), "rk_raft_store")


class BlockTests(unittest.TestCase):
    def test_headings_and_paragraphs(self) -> None:
        out = render_docs.render_markdown("# Title\n\none\ntwo\n\n## Sub")
        self.assertEqual(
            out, "<h1>Title</h1>\n<p>one two</p>\n<h2>Sub</h2>"
        )

    def test_fenced_code_is_escaped(self) -> None:
        out = render_docs.render_markdown("```sh\necho <hi>\n```")
        self.assertEqual(
            out, '<pre><code class="language-sh">echo &lt;hi&gt;</code></pre>'
        )

    def test_nested_list(self) -> None:
        out = render_docs.render_markdown("- one\n  - two\n- three")
        self.assertIn("<ul>", out)
        self.assertIn("<li>one\n<ul>", out)
        self.assertIn("<li>two</li>", out)
        self.assertIn("<li>three</li>", out)

    def test_ordered_list_start(self) -> None:
        out = render_docs.render_markdown("3. three\n4. four")
        self.assertIn('<ol start="3">', out)

    def test_table(self) -> None:
        out = render_docs.render_markdown("| a | b |\n|---|---:|\n| 1 | 2 |")
        self.assertIn("<th>a</th>", out)
        self.assertIn('<td style="text-align:right">2</td>', out)

    def test_blockquote(self) -> None:
        out = render_docs.render_markdown("> **note**\n> more")
        self.assertEqual(
            out,
            "<blockquote>\n<p><strong>note</strong> more</p>\n</blockquote>",
        )


class SiteTests(unittest.TestCase):
    def test_render_site_writes_pages_and_relative_links(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "nav.json").write_text(
                json.dumps(
                    {
                        "sections": [
                            {
                                "title": "Getting started",
                                "pages": [
                                    {"title": "Home", "slug": "", "source": "index.md"},
                                    {"title": "Quick", "slug": "quick", "source": "quick.md"},
                                ],
                            }
                        ]
                    }
                )
            )
            (root / "index.md").write_text("# Home\n")
            (root / "quick.md").write_text("# Quick\n")

            written = render_docs.render_site(root)

            self.assertEqual(
                written, [root / "index.html", root / "quick" / "index.html"]
            )
            home = (root / "index.html").read_text()
            quick = (root / "quick" / "index.html").read_text()
            self.assertIn('href="../style.css"', home)
            self.assertIn('href="../../style.css"', quick)
            self.assertIn('href="../docs/quick/"', home)
            self.assertIn('href="../../docs/"', quick)
            self.assertIn('<h1>Quick</h1>', quick)

    def test_published_operator_pages_have_valid_relative_links(self) -> None:
        docs = HERE.parents[1] / "dashboard" / "docs"
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for source in (docs / "nav.json", *docs.glob("*.md")):
                (root / source.name).symlink_to(source)
            pages = {p.resolve() for p in render_docs.render_site(root)}
            self.assertEqual(len(pages), len(list(docs.glob("*.md"))))
            for page in pages:
                article = page.read_text().split("<article", 1)[1].split("</article>", 1)[0]
                for href in re.findall(r'href="([^"]+)"', article):
                    if href.startswith(("https://", "#")) or href == "..":
                        continue
                    target = page.parent / href.split("#")[0]
                    self.assertIn((target / "index.html").resolve(), pages, f"{page} links to {href}")

    def test_missing_source_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "nav.json").write_text(
                json.dumps(
                    {
                        "sections": [
                            {
                                "title": "S",
                                "pages": [
                                    {"title": "Gone", "slug": "", "source": "gone.md"}
                                ],
                            }
                        ]
                    }
                )
            )
            with self.assertRaises(SystemExit):
                render_docs.render_site(root)


if __name__ == "__main__":
    unittest.main()

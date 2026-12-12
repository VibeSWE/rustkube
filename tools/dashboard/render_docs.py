#!/usr/bin/env python3
"""Render dashboard/docs Markdown into static HTML for GitHub Pages.

Stdlib only: the Pages artifact is uploaded as-is, so Markdown has to become
HTML before `actions/upload-pages-artifact`. The supported subset is what the
docs use: headings, paragraphs, fenced code, flat and nested lists, tables,
blockquotes, rules, links, inline code, bold and italics.
"""
from __future__ import annotations

import argparse
import html
import json
import pathlib
import re

REPO_URL = "https://github.com/VibeSWE/rustkube"

PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title} · RustKube docs</title>
  <meta name="description" content="RustKube documentation: a first-principles, Kubernetes-compatible orchestrator in Rust.">
  <link rel="stylesheet" href="{up}style.css">
  <link rel="stylesheet" href="{up}docs.css">
</head>
<body class="docs">
  <header class="top">
    <div>
      <h1><a href="{up}docs/">RustKube</a> <span class="sub">docs</span></h1>
    </div>
    <div class="actions">
      <a class="button" href="{up}">Dashboard</a>
      <a class="button" href="{repo}" rel="noreferrer">Repository</a>
    </div>
  </header>
  <div class="docs-layout">
    {nav}
    <main class="docs-main">
      <article class="panel docs-content">
        <p class="docs-source"><a href="{source_url}" rel="noreferrer">Edit this page</a></p>
        {content}
      </article>
      {pager}
      <footer>
        <p>RustKube documentation. Source: <code>dashboard/docs/</code>, rendered by
          <code>tools/dashboard/render_docs.py</code>.</p>
      </footer>
    </main>
  </div>
  <script>
  (() => {{
    const filter = document.getElementById("docs-filter");
    if (!filter) return;
    filter.addEventListener("input", () => {{
      const query = filter.value.trim().toLowerCase();
      for (const link of document.querySelectorAll(".docs-nav a[data-page]")) {{
        link.parentElement.hidden =
          query !== "" && !link.textContent.toLowerCase().includes(query);
      }}
    }});
  }})();
  </script>
</body>
</html>
"""


def inline(text: str) -> str:
    """Render inline Markdown (code spans, links, bold, italics) with escaping."""
    out: list[str] = []
    pos = 0
    for match in re.finditer(r"`([^`\n]+)`", text):
        out.append(_inline_text(text[pos : match.start()]))
        out.append("<code>" + html.escape(match.group(1)) + "</code>")
        pos = match.end()
    out.append(_inline_text(text[pos:]))
    return "".join(out)


def _inline_text(text: str) -> str:
    text = html.escape(text, quote=False)
    text = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", _link, text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"(?<![\w*])\*([^*\n]+)\*(?![\w*])", r"<em>\1</em>", text)
    text = re.sub(r"(?<![\w_])_([^_\n]+)_(?![\w_])", r"<em>\1</em>", text)
    return text


def _link(match: re.Match[str]) -> str:
    href = match.group(2).replace('"', "&quot;")
    return f'<a href="{href}">{match.group(1)}</a>'


def render_markdown(source: str) -> str:
    """Render the supported Markdown subset to HTML."""
    lines = source.splitlines()
    blocks: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue

        fence = re.match(r"^(```|~~~)\s*([\w+-]*)\s*$", line)
        if fence:
            marker, language = fence.group(1), fence.group(2)
            i += 1
            code: list[str] = []
            while i < len(lines) and not re.match(
                rf"^\s*{re.escape(marker)}\s*$", lines[i]
            ):
                code.append(lines[i])
                i += 1
            i += 1
            cls = f' class="language-{language}"' if language else ""
            blocks.append(
                f"<pre><code{cls}>" + html.escape("\n".join(code)) + "</code></pre>"
            )
            continue

        heading = re.match(r"^(#{1,6})\s+(.*)$", line)
        if heading:
            level = len(heading.group(1))
            blocks.append(
                f"<h{level}>{inline(heading.group(2).strip())}</h{level}>"
            )
            i += 1
            continue

        if re.match(r"^\s*(-{3,}|\*{3,}|_{3,})\s*$", line):
            blocks.append("<hr>")
            i += 1
            continue

        if line.lstrip().startswith("|") and i + 1 < len(lines):
            aligns = _table_aligns(lines[i + 1])
            if aligns is not None:
                table, i = _render_table(lines, i, aligns)
                blocks.append(table)
                continue

        if line.lstrip().startswith(">"):
            quote: list[str] = []
            while i < len(lines) and lines[i].lstrip().startswith(">"):
                quote.append(re.sub(r"^\s*>\s?", "", lines[i]))
                i += 1
            blocks.append(
                "<blockquote>\n"
                + render_markdown("\n".join(quote))
                + "\n</blockquote>"
            )
            continue

        if _item_match(line):
            listing, i = _render_list(lines, i)
            blocks.append(listing)
            continue

        paragraph: list[str] = []
        while i < len(lines) and lines[i].strip():
            if paragraph and _starts_block(lines, i):
                break
            paragraph.append(lines[i].strip())
            i += 1
        blocks.append("<p>" + inline(" ".join(paragraph)) + "</p>")
    return "\n".join(blocks)


def _item_match(line: str) -> re.Match[str] | None:
    return re.match(r"^(\s*)([-*+]|\d+\.)\s+(.*)$", line)


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _starts_block(lines: list[str], i: int) -> bool:
    line = lines[i]
    if (
        re.match(r"^(#{1,6})\s+", line)
        or re.match(r"^(```|~~~)", line)
        or re.match(r"^\s*(-{3,}|\*{3,}|_{3,})\s*$", line)
        or re.match(r"^\s*>", line)
        or _item_match(line)
    ):
        return True
    return (
        line.lstrip().startswith("|")
        and i + 1 < len(lines)
        and _table_aligns(lines[i + 1]) is not None
    )


def _split_row(line: str) -> list[str]:
    row = line.strip()
    if row.startswith("|"):
        row = row[1:]
    if row.endswith("|"):
        row = row[:-1]
    return [cell.strip() for cell in row.split("|")]


def _table_aligns(line: str) -> list[str | None] | None:
    cells = _split_row(line)
    if not cells:
        return None
    aligns: list[str | None] = []
    for cell in cells:
        if not re.fullmatch(r":?-{3,}:?", cell):
            return None
        left, right = cell.startswith(":"), cell.endswith(":")
        aligns.append(
            "center" if left and right else "right" if right else "left" if left else None
        )
    return aligns


def _render_table(
    lines: list[str], start: int, aligns: list[str | None]
) -> tuple[str, int]:
    header = _split_row(lines[start])
    i = start + 2
    rows: list[list[str]] = []
    while i < len(lines) and lines[i].strip().startswith("|"):
        rows.append(_split_row(lines[i]))
        i += 1
    out = ['<div class="table-wrap"><table>', "<thead><tr>"]
    out.extend(f"<th>{inline(cell)}</th>" for cell in header)
    out.append("</tr></thead>")
    out.append("<tbody>")
    for row in rows:
        out.append("<tr>")
        for k, cell in enumerate(row):
            align = aligns[k] if k < len(aligns) else None
            style = f' style="text-align:{align}"' if align else ""
            out.append(f"<td{style}>{inline(cell)}</td>")
        out.append("</tr>")
    out.append("</tbody></table></div>")
    return "\n".join(out), i


def _render_list(lines: list[str], start: int) -> tuple[str, int]:
    first = lines[start]
    indent = _indent(first)
    ordered = bool(re.match(r"^\s*\d+\.", first))
    items: list[str] = []
    i = start
    while i < len(lines):
        if not lines[i].strip():
            j = i
            while j < len(lines) and not lines[j].strip():
                j += 1
            if j < len(lines) and _same_item_kind(lines[j], indent, ordered):
                i = j
            else:
                break
        match = _item_match(lines[i])
        if (
            not match
            or len(match.group(1)) != indent
            or bool(re.match(r"^\s*\d+\.", lines[i])) != ordered
        ):
            break
        item = [match.group(3)]
        i += 1
        while i < len(lines):
            nxt = lines[i]
            if not nxt.strip():
                if i + 1 < len(lines) and _indent(lines[i + 1]) > indent:
                    item.append("")
                    i += 1
                    continue
                break
            if _indent(nxt) > indent:
                item.append(nxt[min(len(nxt), indent + 2) :])
                i += 1
            else:
                break
        items.append("\n".join(item))

    tag = "ol" if ordered else "ul"
    start_attr = ""
    if ordered:
        number = int(re.match(r"^\s*(\d+)\.", first).group(1))
        if number != 1:
            start_attr = f' start="{number}"'
    body: list[str] = []
    for item in items:
        inner = render_markdown(item)
        inner = re.sub(r"^<p>(.*?)</p>", r"\1", inner, count=1, flags=re.S)
        body.append(f"<li>{inner}</li>")
    return f"<{tag}{start_attr}>\n" + "\n".join(body) + f"\n</{tag}>", i


def _same_item_kind(line: str, indent: int, ordered: bool) -> bool:
    match = _item_match(line)
    return (
        match is not None
        and len(match.group(1)) == indent
        and bool(re.match(r"^\s*\d+\.", line)) == ordered
    )


def _output_path(root: pathlib.Path, slug: str) -> pathlib.Path:
    return root / slug / "index.html" if slug else root / "index.html"


def _nav_html(nav: dict, current_slug: str, up: str) -> str:
    out = [
        '<nav class="docs-nav" aria-label="Documentation">',
        f'<a class="docs-brand" href="{up}docs/">RustKube <span>docs</span></a>',
        '<input id="docs-filter" class="docs-filter" type="search" '
        'placeholder="Filter pages…" aria-label="Filter pages">',
    ]
    for section in nav["sections"]:
        out.append(f'<p class="docs-section">{html.escape(section["title"])}</p>')
        out.append("<ul>")
        for page in section["pages"]:
            slug = page["slug"]
            href = up + "docs/" + (slug + "/" if slug else "")
            current = ' aria-current="page"' if slug == current_slug else ""
            out.append(
                f'<li><a data-page href="{href}"{current}>'
                f'{html.escape(page["title"])}</a></li>'
            )
        out.append("</ul>")
    out.append("</nav>")
    return "\n".join(out)


def _pager(pages: list[dict], current_slug: str, up: str) -> str:
    index = next(k for k, page in enumerate(pages) if page["slug"] == current_slug)
    links: list[str] = []
    if index:
        page = pages[index - 1]
        href = up + "docs/" + (page["slug"] + "/" if page["slug"] else "")
        links.append(
            f'<a class="docs-prev" href="{href}">← {html.escape(page["title"])}</a>'
        )
    if index + 1 < len(pages):
        page = pages[index + 1]
        href = up + "docs/" + (page["slug"] + "/" if page["slug"] else "")
        links.append(
            f'<a class="docs-next" href="{href}">{html.escape(page["title"])} →</a>'
        )
    return (
        '<nav class="docs-pager" aria-label="Previous and next pages">'
        + "".join(links)
        + "</nav>"
    )


def render_site(root: pathlib.Path) -> list[pathlib.Path]:
    """Render every page listed in ``root/nav.json``; return the files written."""
    nav = json.loads((root / "nav.json").read_text(encoding="utf-8"))
    pages = [page for section in nav["sections"] for page in section["pages"]]
    slugs = [page["slug"] for page in pages]
    if len(slugs) != len(set(slugs)):
        raise SystemExit(f"duplicate slug in {root / 'nav.json'}")

    written: list[pathlib.Path] = []
    for page in pages:
        source = root / page["source"]
        if not source.is_file():
            raise SystemExit(f"missing docs source: {source}")
        out = _output_path(root, page["slug"])
        up = "../" * len(out.relative_to(root).parts)
        content = render_markdown(source.read_text(encoding="utf-8"))
        source_url = f"{REPO_URL}/blob/main/dashboard/docs/{page['source']}"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            PAGE.format(
                title=html.escape(page["title"]),
                up=up,
                repo=REPO_URL,
                nav=_nav_html(nav, page["slug"], up),
                pager=_pager(pages, page["slug"], up),
                source_url=source_url,
                content=content,
            ),
            encoding="utf-8",
        )
        written.append(out)
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=pathlib.Path("dashboard/docs"),
        help="docs source directory containing nav.json (default: dashboard/docs)",
    )
    args = parser.parse_args(argv)
    for path in render_site(args.root):
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

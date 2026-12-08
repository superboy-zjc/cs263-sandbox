"""Checks the browser's Markdown renderer with Node.js, when it is present.

The renderer turns untrusted model output into page elements, so two
properties matter: it always finishes, and it emits only its fixed set of
elements.
"""

import json
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "static" / "markdown.js"
HARNESS = r"""
const fs = require('fs');
class Node {
  constructor(tag) { this.tag = tag; this.children = []; }
  append(...items) { this.children.push(...items); }
  set textContent(value) { this.children = [String(value)]; }
  child(tag) { const n = new Node(tag); this.children.push(n); return n; }
  createTHead() { return this.child('thead'); }
  createTBody() { return this.child('tbody'); }
  insertRow() { return this.child('tr'); }
}
global.document = {createElement: (tag) => new Node(tag)};
const Module = require('module');
const loaded = new Module('markdown');
const request = JSON.parse(fs.readFileSync(0, 'utf8'));
loaded._compile(
    fs.readFileSync(request.script, 'utf8') + '\nmodule.exports = Markdown;',
    'markdown.js');
const describe = (node) => typeof node === 'string' ? node :
    {tag: node.tag, href: node.href, src: node.src,
     children: node.children.map(describe)};
console.log(JSON.stringify(
    request.inputs.map((text) => describe(loaded.exports.render(text)))));
"""
ALLOWED_TAGS = {
    "div", "p", "br", "strong", "em", "code", "pre", "a", "img", "ul", "ol",
    "li", "blockquote", "table", "thead", "tbody", "tr", "th", "td", "h3",
    "h4", "h5", "h6",
}  # fmt: skip
INPUTS = [
    "**East** led the quarter with *Q3* revenue of `$1`.",
    "| A | B |\n| --- | ---: |\n| 1 | **2** |\n\nAfter the table.",
    "# Title\n\n- one\n- two\n\n1. first\n\n> quoted **text**\n\n"
    "```python\nimport os\n```",
    "![chart](reports/chart.png) ![out](http://evil.example/x.png) "
    "![up](reports/../hr/x.png)",
    "[site](https://example.org) [script](javascript:alert(1))",
    "<script>alert(1)</script> <img src=x onerror=alert(1)>",
    "****\n**\n* *\n| only pipe\n|---|\n#nospace\n>\n```",
    "*" * 300 + "a" + "*" * 300,
    "**" * 200,
    "",
]


def _walk(node):
    if isinstance(node, str):
        return
    yield node
    for child in node["children"]:
        yield from _walk(child)


@unittest.skipIf(shutil.which("node") is None, "Node.js is not installed")
class MarkdownRendererTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        completed = subprocess.run(
            ["node", "-e", HARNESS],
            input=json.dumps({"script": str(SCRIPT), "inputs": INPUTS}),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if completed.returncode != 0:
            raise AssertionError(completed.stderr[-800:])
        cls.trees = json.loads(completed.stdout)

    def test_every_input_finishes_and_uses_only_known_elements(self):
        self.assertEqual(len(self.trees), len(INPUTS))
        for tree in self.trees:
            for node in _walk(tree):
                self.assertIn(node["tag"], ALLOWED_TAGS)

    def test_markup_in_text_stays_text(self):
        tree = self.trees[5]
        self.assertNotIn("script", [node["tag"] for node in _walk(tree)])
        self.assertIn("<script>alert(1)</script>", json.dumps(tree))

    def test_only_workspace_images_and_web_links_are_live(self):
        images = [n for n in _walk(self.trees[3]) if n["tag"] == "img"]
        self.assertEqual(len(images), 1)
        self.assertTrue(images[0]["src"].startswith("/api/files/content?name="))
        links = [n for n in _walk(self.trees[4]) if n["tag"] == "a"]
        self.assertEqual(
            [link["href"] for link in links], ["https://example.org"]
        )

    def test_emphasis_and_tables_are_rendered(self):
        tags = [node["tag"] for node in _walk(self.trees[0])]
        self.assertEqual(tags.count("strong"), 1)
        self.assertEqual(tags.count("em"), 1)
        table = [node["tag"] for node in _walk(self.trees[1])]
        self.assertEqual(table.count("td"), 2)
        self.assertEqual(table.count("th"), 2)


if __name__ == "__main__":
    unittest.main()

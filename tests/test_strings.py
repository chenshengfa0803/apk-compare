"""End-to-end string counts, optional disclosure and score independence."""
import json
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from apkcompare.compare import compare
from apkcompare.report import render
from apkcompare.scan import Scan
from apkcompare.strings import Inventory, compare_strings, string_kind, string_metric
from compare import main

ROOT = Path(__file__).resolve().parents[1]


def ingest(inventory, name, payload):
    data = payload if isinstance(payload, bytes) else payload.encode("utf-8")
    kind = inventory.request(name, len(data), flutter=False)
    if kind:
        inventory.read(kind, name, data)


def embedded(html):
    return json.loads(html.split('id="data" type="application/json">', 1)[1].split("</script>", 1)[0])


class InventoryTests(unittest.TestCase):
    def test_group_and_global_counts_across_names_and_sources(self):
        a, b = Inventory(), Inventory()
        ingest(a, "assets/z.txt", "shared\nshared\nOnlyA\nmixed")
        ingest(a, "assets/b.txt", "shared")
        ingest(a, "res/label.xml", '<label title="shared">fromXML</label>')
        ingest(b, "res/label.xml", '<label title="mixed">shared</label>')
        ingest(b, "assets/b.txt", "shared\nshared\nshared\nfromXML\nOnlyB")
        inventory = compare_strings(a, b)
        self.assertEqual(inventory["summary"], dict(left=6, right=6, common=5, union=7,
                         only_a=1, only_b=1, occurrences_a=9, occurrences_b=9, ratio=5/7))
        # Two texts are in different types on A and B. A single shared text also
        # appears in BOTH groups. Per-kind counts cannot be summed for a global one.
        for kind, common, occurrences in [("assets", 1, 5), ("xml", 3, 4)]:
            row = inventory["groups"][kind]
            self.assertEqual(row["common"], common)
            self.assertEqual((row["occurrences_a"], row["occurrences_b"]), (occurrences, occurrences))
        values = {v: (a, b) for v, a, b in inventory["rows"]}
        self.assertEqual(list(values), sorted(a.values.keys() | b.values.keys()))
        self.assertEqual(values["OnlyA"][1], [])
        self.assertEqual(values["OnlyB"][0], [])

        def counts(side):
            flat = values["shared"][side]
            return {inventory["sources"][i]: n for i, n in zip(flat[::2], flat[1::2])}

        self.assertEqual(counts(0), {("assets", "assets/z.txt"): 2, ("assets", "assets/b.txt"): 1,
                                     ("xml", "res/label.xml"): 1})
        self.assertEqual(counts(1), {("assets", "assets/b.txt"): 3, ("xml", "res/label.xml"): 1})
        self.assertFalse(string_metric(inventory)["matched"])

    def test_no_normalization_or_silent_truncation(self):
        a, b = Inventory(), Inventory()
        long_value = "长" * 70000
        ingest(a, "assets/a.json", json.dumps(["Case", " é ", "é", "", "😀", long_value, "line\n2"]))
        ingest(b, "assets/b.json", json.dumps(["case", "é ", "e\u0301", "", "😀", long_value, "line\n2"]))
        report = compare_strings(a, b)
        self.assertEqual({v for v, left, right in report["rows"] if left and right},
                         {"", "😀", long_value, "line\n2"})
        self.assertEqual(report["summary"]["only_b"], 3)
        self.assertEqual(report["summary"]["only_a"], 3)

    def test_asset_encodings_escaped_values_and_repeated_keys(self):
        inv = Inventory()
        ingest(inv, "assets/values.arb", r'{"name":"\u4e2d","name":"\ud83d\ude00","truncated":"\ud800"}')
        ingest(inv, "assets/table.csv", '"one,two","three\nfour"\n'.encode("utf-16"))
        ingest(inv, "assets/app.properties", "# ignored\nexample=café".encode("latin-1"))
        self.assertEqual(inv.values["name"][-1], 2)
        self.assertEqual(set(inv.values),
                         {"name", "中", "😀", "truncated", "�", "one,two", "three\nfour", "example", "café"})
        self.assertFalse(inv.skipped)

    def test_empty_absent_and_disabled(self):
        left, right = Inventory(), Inventory()
        self.assertIsNone(compare_strings(left, right)["summary"]["ratio"])
        ingest(left, "assets/file.txt", "one")
        self.assertIsNone(compare_strings(left, right)["summary"]["ratio"])
        ingest(right, "assets/file.txt", "two")
        self.assertEqual(compare_strings(left, right)["summary"]["ratio"], 0)
        disabled = Inventory(enabled=False)
        ingest(disabled, "assets/a.txt", "unseen")
        disabled.read("assets", "assets/b.txt", b"unseen")
        self.assertFalse(disabled.sources or disabled.values or disabled.input_bytes)
        self.assertIsNone(compare_strings(disabled, left))
        self.assertIsNone(compare_strings(left, disabled))

    def test_review_counts_are_distinct_per_side_and_link_to_rows(self):
        left, right = Inventory(), Inventory()
        dummy = "api_key=placeholder_demo_12345"
        url = "http://qa.invalid/content"
        path = "file:///Users/test/project/lib/app.dart"
        ignored = ["http://localhost/abc", "http://schemas.android.com/apk/res/android",
                   "http://127.0.0.1/docs", "https://qa.invalid/content", "password=short"]
        ingest(left, "assets/catalog.txt", "\n".join([dummy, dummy, url, *ignored]))
        ingest(left, "assets/other.txt", dummy)
        ingest(right, "assets/catalog.txt", "\n".join([url, path, path]))
        result = compare_strings(left, right)
        self.assertEqual(result["review"], [dict(credential=1, cleartext=1, debug=0),
                                            dict(credential=0, cleartext=1, debug=1)])
        for key, expected in (("credential", dummy), ("cleartext", url), ("debug", path)):
            self.assertEqual([result["rows"][i][0] for i in result["flagged"][key]], [expected])

    def test_member_kinds_and_input_budget(self):
        self.assertEqual(string_kind("lib/arm64-v8a/libapp.so", True), "flutter")
        self.assertEqual(string_kind("lib/arm64-v8a/libapp.so", False), "native")
        self.assertEqual(string_kind("assets/flutter_assets/kernel_blob.bin", True), "kernel")
        self.assertEqual(string_kind("classes23.dex", False), "dex")
        self.assertEqual(string_kind("assets/index.android.bundle", False), "js")
        self.assertIsNone(string_kind("res/drawable/icon.png", False))
        with patch.multiple("apkcompare.strings", MAX_FILE=4, MAX_INPUT=6):
            inv = Inventory()
            for idx, text in enumerate(("large", "1234", "abc", "ok")):
                ingest(inv, f"assets/{idx}.txt", text)
        self.assertEqual(set(inv.values), {"1234", "ok"})
        self.assertEqual(inv.input_bytes, 6)
        self.assertEqual([path for path, _ in inv.skipped], ["assets/0.txt", "assets/2.txt"])
        self.assertFalse(inv.full)

    def test_capacity_preserves_existing_rows_and_notifies_skips(self):
        for key, limit in (("MAX_UNIQUE", 1), ("MAX_BYTES", 3), ("MAX_LINKS", 1)):
            with self.subTest(limit=key), patch("apkcompare.strings." + key, limit):
                inv = Inventory()
                ingest(inv, "assets/data.txt", "中\n中\nnew")
                ingest(inv, "assets/skipped.txt", "no")
                self.assertTrue(inv.full)
                self.assertEqual(inv.text_bytes, 3)
                self.assertEqual(inv.values, {"中": [0, 2]})
                self.assertEqual([p for p, _ in inv.skipped], ["assets/data.txt", "assets/skipped.txt"])
                self.assertEqual(compare_strings(Inventory(), inv)["skipped"], [[], inv.skipped])

    def test_recover_from_malformed_members(self):
        inv = Inventory()
        broken = {"classes2.dex": b"bad", "resources.arsc": b"bad", "res/menu.xml": b"<unclosed>",
                  "assets/partial.json": b'{"before":"ok","bad":"unterminated', "assets/bad.txt": b"\x00"}
        for name, data in broken.items():
            ingest(inv, name, data)
        ingest(inv, "assets/good.txt", "after")
        self.assertEqual([name for name, _ in inv.skipped], list(broken))
        self.assertIn("ok", inv.values)
        self.assertIn("after", inv.values)
        self.assertFalse(inv.full)


class StringReportTests(unittest.TestCase):
    def test_html_script_termination_and_source_names_stay_in_data(self):
        left = Scan(dict(package="a", sha256="a", certs=[]))
        right = Scan(dict(package="b", sha256="b", certs=[]))
        raw = '</script><script>alert("unsafe")</script>&\u2028\u2029'
        name = "assets/</script><img src=x onerror=alert(1)>.json"
        ingest(left.strings, name, json.dumps([raw, "api_key=placeholder_demo_12345"]))
        result = compare(left, right)
        html = render(result)
        self.assertNotIn(raw, html)
        self.assertNotIn("<img src=x onerror=alert(1)>", html)
        self.assertNotIn('<script>alert("unsafe")', html)
        data = embedded(html)
        self.assertIn(raw, [row[0] for row in data["strings"]["rows"]])
        self.assertIn(["assets", name], data["strings"]["sources"])
        self.assertNotIn("placeholder_demo", str(result["recommendations"]))

    @patch("apkcompare.manifest._tool", return_value=None)
    def test_cli_toggle_keeps_verdict_and_omits_raw_payloads(self, _):
        # Intercept both save calls: exercises the CLI, scanner and serializer
        # without creating reports, invoking a browser or requiring an SDK.
        def run(*flags):
            files, output = {}, StringIO()
            args = [str(ROOT / "examples" / f"{name}.apk") for name in ("tide", "harbor")]
            args += ["--no-images", "-o", "memory.html", "--json", "memory.json", "--force", *flags]
            with patch("compare.save", side_effect=lambda path, text, _: files.update({path.suffix: text})):
                with redirect_stdout(output):
                    self.assertEqual(main(args), 0)
            report = json.loads(files[".json"])
            self.assertEqual(embedded(files[".html"]), report)
            self.assertIn("整改建议", output.getvalue())
            self.assertIn(report["recommendations"][0]["action"], output.getvalue())
            self.assertNotIn("/api/note/history", output.getvalue())
            return report, files

        enabled, _ = run()
        disabled, files = run("--no-strings")
        self.assertIn("/api/note/history", [r[0] for r in enabled["strings"]["rows"]])
        self.assertTrue({"dex", "resources", "names", "xml", "assets"} <= enabled["strings"]["groups"].keys())
        self.assertIsNone(disabled["strings"])
        self.assertEqual(disabled["verdict"], enabled["verdict"])
        self.assertEqual(disabled["metrics"], [m for m in enabled["metrics"] if m["key"] != "strings"])
        self.assertNotIn("/api/note/history", files[".html"])
        self.assertNotIn("/api/note/history", files[".json"])

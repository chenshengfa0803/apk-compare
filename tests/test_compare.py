import contextlib
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from apkcompare.compare import compare, file_changes, metric
from apkcompare.report import render
from apkcompare.scan import Scan, app_bundle, is_content, scan
from compare import main

ROOT = Path(__file__).resolve().parents[1]


def sample(name):
    return Scan(dict(sha256=name, certs=["debug"], debug_signer=True, package="org.example." + name,
                     tech="Android / 其他"))


def populate(scan_result, *keys, prefix="shared"):
    for key in keys:
        scan_result.features[key] = {prefix + str(i) for i in range(20)}


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        self.a, self.b = sample("a"), sample("b")

    def verdict(self):
        return compare(self.a, self.b)["verdict"]

    def test_absent_and_disjoint_are_distinct(self):
        self.a.features["assets"] = {"a"}
        self.assertIsNone(metric("assets", self.a, self.b)["ratio"])
        self.b.features["assets"] = {"b"}
        self.assertEqual(metric("assets", self.a, self.b)["ratio"], 0)
        self.assertEqual(self.verdict()["level"], "unknown")
        self.b.features["assets"] = {"a"}
        m = metric("assets", self.a, self.b)
        self.assertTrue(m["thin"])
        self.assertFalse(m["matched"])

    def test_same_file_then_same_package_then_signer(self):
        self.assertEqual(compare(self.a, self.a)["verdict"]["title"], "同一份 APK")
        self.b.meta["package"] = self.a.meta["package"]
        self.assertEqual(self.verdict()["level"], "same")
        self.b.meta["certs"] = ["different"]
        self.assertEqual(self.verdict()["title"], "同包名，签名不同")
        self.b.meta["certs"] = []
        self.assertEqual(self.verdict()["signing"], "未确认")

    def test_app_code_with_content_and_degraded_inputs(self):
        for app in (self.a, self.b):
            populate(app, "package_methods", "routes", "assets")
        self.assertEqual(self.verdict()["level"], "high")
        self.b.incomplete = True
        self.assertEqual(self.verdict()["level"], "review")
        self.b.meta["requires_splits"] = True
        self.assertEqual(self.verdict()["level"], "unknown")
        self.b.meta["requires_splits"] = False
        self.b.meta["package"] = ""
        self.assertEqual(self.verdict()["level"], "unknown")

    def test_multiple_weak_signals_do_not_replace_code(self):
        for app in (self.a, self.b):
            populate(app, "sdks", "native", "methods", "permissions", "pictures", "layouts")
        self.assertEqual(self.verdict()["level"], "unknown")
        for app in (self.a, self.b):
            populate(app, "assets", "routes", "texts")
        self.assertEqual(self.verdict()["level"], "review")

    def test_shared_flutter_and_sdk_only(self):
        for app in (self.a, self.b):
            app.meta["tech"] = "Flutter"
            populate(app, "dex_files", "methods", "sdks")
            for module in ("flutter", "chat_sdk", "device_info_plus", "maps_platform_interface"):
                for i in range(20):
                    app.dart(f"package:{module}/models/model_{i}.dart".encode(), {module})
            app.resources({"call_notification_1": "Notification content", "ucrop_action": "Default value"})
            self.assertFalse(app.features["texts"])
            self.assertFalse(app.features["dart"])
        self.assertEqual(self.verdict()["level"], "unknown")
        self.assertFalse(is_content("assets/flutter_assets/isolate_snapshot_data", 1000))
        self.assertFalse(app_bundle("assets/libapp.so", True))
        self.assertFalse(app_bundle("lib/x86/libapp.so", False))
        self.assertTrue(app_bundle("lib/x86/libapp.so", True))

    def test_opposing_signals_and_low(self):
        populate(self.a, "package_methods", "assets", prefix="a")
        populate(self.b, "package_methods", "assets", prefix="b")
        self.assertEqual(self.verdict()["level"], "low")
        for app in (self.a, self.b):
            populate(app, "dart", "routes", "texts")
        self.assertEqual(self.verdict()["level"], "review")

    def test_complete_dex_equality_is_review_only(self):
        for app in (self.a, self.b):
            populate(app, "dex_files", "methods")
        self.assertEqual(self.verdict()["level"], "review")

    def test_rename_pairs_one_to_one(self):
        self.a.files = {"x": ("1", 1), "y": ("1", 1), "same": ("2", 2), "edited": ("3", 3)}
        self.b.files = {"z": ("1", 1), "same": ("2", 2), "edited": ("4", 4), "new": ("5", 5)}
        rows, counts = file_changes(self.a, self.b)
        self.assertEqual(len(rows), 5)
        self.assertEqual(set(counts.values()), {1})
        self.assertEqual(next(r for r in rows if r[0] == "同内容异名")[2:4], ["x", "z"])

    def test_layout_structure(self):
        self.a.layout(b'<Frame><Row value="1"/><Title/></Frame>')
        self.b.layout(b'<Frame><Row value="2"/><Title/></Frame>')
        self.assertEqual(metric("layouts", self.a, self.b)["ratio"], 1)
        self.b.layout(b"<Frame><Row><Title/></Row></Frame>")
        self.assertEqual(metric("layouts", self.a, self.b)["ratio"], .5)

    def test_unsafe_strings_stay_data(self):
        raw = "</script><img src=x onerror=alert(1)>"
        self.a.meta["name"] = raw
        self.a.literals(b"https://private.invalid/auth/note/list?token=secretvalue")
        self.b.literals(b"/auth/note/list?anything")
        self.assertEqual(metric("routes", self.a, self.b)["ratio"], 1)
        rendered = render(compare(self.a, self.b))
        for key in (raw, "private.invalid", "secretvalue", "/auth/note/"):
            self.assertNotIn(key, rendered)
        value = rendered.split('id="data" type="application/json">')[1].split('</script>')[0]
        self.assertEqual(json.loads(value)["apps"][0]["name"], raw)


class LocalCliTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(dir=ROOT)
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.first = ROOT / "examples/tide.apk"
        self.second = ROOT / "examples/harbor.apk"

    def test_real_demo_pair(self):
        a, b = scan(self.first), scan(self.second)
        report = compare(a, b)
        self.assertEqual(report["verdict"]["level"], "high")
        self.assertEqual(len(a.features["package_methods"] & b.features["package_methods"]), 23)
        self.assertIn("android.permission.VIBRATE", b.features["permissions"] - a.features["permissions"])
        self.assertEqual(report["counts"]["同内容异名"], 1)
        self.assertEqual(report["verdict"], compare(b, a)["verdict"])

    @patch("apkcompare.manifest._tool", return_value=None)
    def test_report_without_sdk_and_no_overwrite(self, _):
        html = self.folder / "测试 报告.html"
        js = self.folder / "测试 报告.json"
        args = [str(self.first), str(self.second), "--no-images", "-o", str(html), "--json", str(js)]
        with contextlib.redirect_stdout(StringIO()):
            self.assertEqual(main(args), 0)
            before = html.read_bytes()
            self.assertIn("org.example.tide", html.read_text(encoding="utf-8"))
            self.assertEqual(json.loads(js.read_text(encoding="utf-8"))["verdict"]["signing"], "未确认")
            with self.assertRaises(ValueError):
                main(args)
            self.assertEqual(html.read_bytes(), before)
            self.assertEqual(main(args + ["--force"]), 0)
            with self.assertRaises(ValueError):
                main([str(self.first), str(self.second), "-o", str(self.first), "--force"])

    def test_corrupt_or_non_apk_zip(self):
        bad = self.folder / "bad.apk"
        report = self.folder / "out.html"
        args = [str(bad), str(self.second), "-o", str(report)]
        with contextlib.redirect_stdout(StringIO()):
            bad.write_bytes(b"invalid")
            with self.assertRaisesRegex(ValueError, "损坏"):
                main(args)
            with ZipFile(bad, "w") as archive:
                archive.writestr("../fake", b"data")
            with self.assertRaisesRegex(ValueError, "AndroidManifest"):
                main(args)
            self.assertFalse(report.exists())

    @patch("apkcompare.manifest._tool", return_value=None)
    def test_malformed_dex_downgrades(self, _):
        bad = self.folder / "odd.apk"
        with ZipFile(bad, "w") as archive:
            archive.writestr("AndroidManifest.xml", '<manifest package="org.example"/>')
            archive.writestr("classes.dex", b"not a dex")
        result = scan(bad)
        self.assertTrue(result.incomplete)
        self.assertTrue(any("DEX" in warning for warning in result.warnings))

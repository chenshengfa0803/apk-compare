"""Actionable review guidance must follow evidence without exposing raw values."""
import json
import unittest

from apkcompare.advice import recommendations
from apkcompare.compare import METRICS, judge, metric
from apkcompare.scan import Scan


def app(name):
    return Scan(dict(sha256=name, package="org.example." + name,
                     certs=["test-release"], tech="Android / 其他"))


class AdviceTests(unittest.TestCase):
    def setUp(self):
        self.a, self.b = app("one"), app("two")

    def share(self, *features):
        for key in features:
            values = {f"private-{key}-{i}" for i in range(22)}
            self.a.features[key] = values
            self.b.features[key] = values.copy()

    def report(self, strings=None):
        metrics = {k: metric(k, self.a, self.b) for k in METRICS}
        verdict = judge(self.a, self.b, metrics)
        result = recommendations(self.a, self.b, verdict, metrics, strings)
        self.assertTrue(1 <= len(result) <= 6)
        priorities = ["高中低".index(item["priority"]) for item in result]
        self.assertEqual(sorted(priorities), priorities)
        for item in result:
            self.assertEqual(set(item), {"priority", "title", "evidence", "action", "check", "targets"})
            self.assertTrue(all(isinstance(v, str) and v.strip() for k, v in item.items() if k != "targets"))
            self.assertTrue(item["targets"])
            allowed = set(METRICS) | {"meta", "diff", "method", "strings/credential", "strings/cleartext", "strings/debug"}
            self.assertTrue(set(item["targets"]) <= allowed)
        self.assertNotIn("private-", str(result))
        return result

    def test_identical_takes_precedence(self):
        self.share("package_methods", "assets", "routes")
        self.b = self.a
        self.a.meta["requires_splits"] = True
        result = self.report()
        self.assertIn("SHA-256", result[0]["evidence"])
        self.assertEqual(len(result), 1)

    def test_same_package_signing_and_variants(self):
        self.b.meta["package"] = self.a.meta["package"]
        self.share("package_methods", "assets", "texts")
        self.assertIn("构建版本", self.report()[0]["title"])
        self.b.meta["certs"] = ["other"]
        result = self.report()
        self.assertIn("签名差异", result[0]["title"])
        self.assertEqual(result[0]["priority"], "高")
        self.assertNotIn("合并", str(result))
        self.b.meta["certs"] = []
        self.assertIn("B 未能验证签名", str(self.report()))
        self.assertNotIn("签名差异", str(self.report()))

    def test_missing_metadata_and_incomplete(self):
        self.share("package_methods", "assets", "routes")
        self.b.incomplete = True
        self.assertIn("B 的部分代码", self.report()[0]["evidence"])
        self.b.meta["package"] = ""
        self.assertIn("B 未能识别包名", self.report()[0]["evidence"])
        self.b.meta["split"] = "config.xxhdpi"
        self.assertIn("拆分安装", self.report()[0]["evidence"])
        self.assertNotIn("合并", str(self.report()))
        self.assertIn("包名", recommendations(Scan({}), Scan({}), {}, {}, None)[0]["evidence"])

    def test_distinct_ids_with_multiple_hits(self):
        self.share("package_methods", "assets", "texts", "routes")
        self.a.features["package_methods"].add("private-extra")
        result = self.report()
        self.assertEqual(result[0]["priority"], "高")
        self.assertEqual(result[0]["targets"], ["package_methods", "assets"])
        self.assertIn("22 项", result[0]["evidence"])
        self.assertIn("95.7%", result[0]["evidence"])
        self.assertIn("迁移", result[0]["check"])
        self.assertIn("默认文案", str(result))
        self.assertIn("疑似业务路径", str(result))

    def test_only_assets_paths_or_sdk(self):
        for key, title in (("assets", "共用素材"), ("texts", "共用默认文案"),
                           ("routes", "共同路径"), ("dart", "Dart 路径"),
                           ("sdks", "第三方依赖"), ("methods", "第三方依赖")):
            with self.subTest(key=key):
                self.a.features.clear()
                self.b.features.clear()
                self.share(key)
                self.assertIn(title, self.report()[0]["title"])
                self.assertNotIn("合并", str(self.report()))

    def test_flutter_shared_dex_is_not_an_app_code_hit(self):
        self.share("dex_files", "methods")
        self.assertIn("DEX 文件内容", str(self.report()))
        self.a.meta["tech"] = self.b.meta["tech"] = "Flutter"
        self.share("assets", "texts")
        self.assertNotIn("DEX 文件内容", str(self.report()))
        self.assertIn("重复内容", self.report()[0]["title"])

    def test_negligible_overlap_vs_no_observations(self):
        self.assertIn("缺少", self.report()[0]["evidence"])
        self.share("package_methods", "assets")
        for key in ("package_methods", "assets"):
            self.b.features[key] = {f"private-other-{i}" for i in range(22)}
        result = self.report()
        self.assertEqual(result[0]["priority"], "低")
        self.assertIn("0.0%", result[0]["evidence"])
        self.assertNotIn("合并", str(result))

    def test_side_specific_permissions_signing_and_abi(self):
        self.share("permissions")
        self.a.features["permissions"].add("private-permission")
        self.a.meta.update(abis=["arm64-v8a"], debug_signer=True)
        self.b.meta.update(abis=["x86"])
        result = str(self.report())
        self.assertIn("仅 A 声明 1 项权限，仅 B 声明 0 项权限", result)
        self.assertIn("A 的证书含调试标记", result)
        self.assertIn("架构", result)
        self.a, self.b = self.b, self.a
        self.assertIn("仅 A 声明 0 项权限，仅 B 声明 1 项权限", str(self.report()))

    def test_sensitive_counts_only_and_maximum_size(self):
        self.share("dart", "assets", "texts", "routes")
        self.a.meta.update(abis=["arm64-v8a"], debug_signer=True)
        self.b.meta.update(abis=["x86"])
        self.b.features["permissions"] = {"private-one"}
        review = [{"credential": 2}, {"debug": 8, "cleartext": 6}]
        result = self.report({"review": review, "rows": [("private-value", [], [])]})
        self.assertEqual(len(result), 6)
        self.assertEqual(sum("疑似凭据" in v["title"] for v in result), 1)
        self.assertIn("疑似凭据 A 2 条、B 0 条", result[1]["evidence"])
        self.assertIn("HTTP 地址 A 0 条、B 6 条", result[1]["evidence"])
        self.assertIn("本机构建路径 A 0 条、B 8 条", result[1]["evidence"])
        self.assertEqual(result[1]["priority"], "高")
        self.assertNotIn("泄露", json.dumps(result, ensure_ascii=False))

    def test_no_generic_sensitive_warning_or_raw_rows(self):
        baseline = self.report()
        for strings in ({}, {"review": [{}, {}]}, {"rows": [("private-value", [], [])]}):
            self.assertEqual(self.report(strings), baseline)
        for kind, priority in (("credential", "高"), ("cleartext", "中"), ("debug", "低")):
            result = self.report({"review": [{}, {kind: 3}]})
            targeted = [v for v in result if "B 3 条" in v["evidence"]]
            self.assertEqual([v["priority"] for v in targeted], [priority])

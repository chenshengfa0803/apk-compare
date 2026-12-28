"""In-memory DEX fixtures exercise the sections read by the feature extractor."""
import struct
import unittest

from apkcompare.dex import analyze_dex


def _uleb(value):
    parts = bytearray()
    while value >= 128:
        parts.append(128 | (value & 127))
        value >>= 7
    parts.append(value)
    return parts


def _dex(name="example.app.ui.ProfileActivity", body=(0x1A, 1), literal="上传成功"):
    # Header, string IDs, type ID, method ID, class definition, then data.
    data = bytearray(168)
    data[:8] = b"dex\n039\0"
    struct.pack_into("<14I", data, 56, 3, 112, 1, 124, 0, 0, 0, 0,
                     1, 128, 1, 136, 0, 168)
    for i, text in enumerate(("L" + name.replace(".", "/") + ";", literal, "unused")):
        struct.pack_into("<I", data, 112 + 4 * i, len(data))
        data.extend(_uleb(len(text)))
        data.extend(text.encode("utf-8") + b"\0")
    data.extend(bytes(-len(data) % 4))
    code = len(data)
    data.extend(struct.pack("<HHHHII", 4, 0, 0, 0, 0, len(body)))
    data.extend(struct.pack("<%dH" % len(body), *body))
    struct.pack_into("<I", data, 136 + 24, len(data))
    data.extend(bytes([0, 0, 1, 0, 0, 9]) + _uleb(code))
    struct.pack_into("<III", data, 32, len(data), 112, 0x12345678)
    struct.pack_into("<I", data, 104, len(data) - 168)
    return bytes(data)


class DexTest(unittest.TestCase):
    def test_namespace_and_literals(self):
        result = analyze_dex(_dex(), "example.app")
        self.assertEqual(result["classes"], {"@.ui.ProfileActivity"})
        self.assertEqual(result["strings"], {"上传成功"})
        self.assertEqual(result["package_strings"], result["strings"])
        self.assertEqual(result["package_classes"], 1)
        self.assertFalse(result["methods"])  # Trivial getter
        other = analyze_dex(_dex(), "example.ap")
        self.assertFalse(other["package_strings"])
        self.assertEqual(other["classes"], {"example.app.ui.ProfileActivity"})

    def test_filter_generated_and_sdk(self):
        for name in ("example.app.R$drawable", "okhttp3.internal.PublicSuffixDatabase",
                     "kotlin.collections.CollectionsKt", "io.flutter.embedding.Foo"):
            result = analyze_dex(_dex(name), "example.app")
            self.assertEqual(result["total_classes"], 1)
            self.assertEqual(result["candidate_classes"], 0)
            self.assertFalse(result["strings"])

    def test_obfuscation_registers_and_jumbo_indices(self):
        tail = (0x12, 0x22, 0, 0x70, 0, 0, 0x07, 0x38, 5, 0x6E, 0, 0, 0x0C,
                0x39, 3, 0x01, 0x12, 0x0F)
        a = analyze_dex(_dex(body=(0x1A, 1) + tail), "example.app")
        b = analyze_dex(_dex("a.a", (0x11B, 1, 0) + tail, "rebranded"), "elsewhere")
        self.assertEqual(len(a["methods"]), 1)
        self.assertEqual(a["methods"], a["package_methods"])
        self.assertEqual(a["methods"], b["methods"])
        self.assertEqual(b["strings"], {"rebranded"})
        self.assertFalse(b["package_methods"])
        self.assertFalse(b["classes"])
        c = analyze_dex(_dex(body=(0x1A, 1) + tail[:-1] + (0x11,)), "example.app")
        self.assertNotEqual(a["methods"], c["methods"])

    def test_skip_data_and_operands(self):
        # Apparent string loads are operands or payload, never instructions.
        for units in ((0x0100, 1, 0, 0, 0x1A, 2), (0x0200, 1, 0, 0, 0x1A, 2),
                      (0x0300, 1, 4, 0, 0x1A, 2), (0xFA, 0, 0x1A, 2),
                      (0x18, 0, 0, 0x1A, 2)):
            data = _dex(body=units + (0x1A, 1))
            self.assertEqual(analyze_dex(data, "example.app")["strings"], {"上传成功"})

    def test_long_literal_skipped(self):
        result = analyze_dex(_dex(literal="x" * 5000), "example.app")
        self.assertFalse(result["strings"])
        self.assertTrue(result["warnings"])

    def test_invalid(self):
        data = bytearray(_dex())
        struct.pack_into("<I", data, 136 + 24, 0xFFFFFFFF)
        for sample in (data, b"", _dex()[:-1], _dex(body=(0x1A, 20)),
                       _dex(body=(0xE3,)), _dex(body=(0x0300, 8, 9999, 0)),
                       _dex(body=(0x1B, 1)), _dex(body=(0x1A, 1, 0x2A))):
            with self.assertRaises(ValueError):
                analyze_dex(sample, "example.app")

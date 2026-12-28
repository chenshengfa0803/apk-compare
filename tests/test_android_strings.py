"""Offline Android table parsing. Fixtures include SDK and unreferenced strings."""
import struct
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from apkcompare.android_strings import dex_strings, resources_strings, xml_strings
from tests.test_dex import _dex, _uleb
from tests.test_manifest import _binary


def _chunk(kind, header, body):
    return struct.pack("<HHI", kind, 8 + len(header), 8 + len(header) + len(body)) + header + body


def _pool(words, utf8, styled=False):
    def length(n):
        if n < 128:
            return bytes([n])
        return bytes([128 | (n >> 8), n & 255])

    offsets = bytearray()
    body = bytearray()
    for word in words:
        offsets.extend(struct.pack("<I", len(body)))
        utf16 = word.encode("utf-16-le")
        units = len(utf16) // 2
        if utf8:
            raw = word.encode()
            body.extend(length(units) + length(len(raw)) + raw + b"\0")
        else:
            if units >= 32768:
                body.extend(struct.pack("<H", 0x8000 | (units >> 16)))
            body.extend(struct.pack("<H", units & 65535) + utf16 + b"\0\0")
    body.extend(bytes(-len(body) % 4))
    if styled:
        offsets.extend(bytes(4))
    start = 28 + len(offsets)
    header = struct.pack("<5I", len(words), int(styled), 256 if utf8 else 0,
                         start, start + len(body) if styled else 0)
    return _chunk(1, header, offsets + body + (b"\xff" * 12 if styled else b""))


def _arsc(words):
    values = _pool(words, True, styled=True)
    types = _pool(["string", "drawable"], False)
    names = _pool(["title", "logo"], True)
    header = bytearray(280)
    struct.pack_into("<III", header, 260, 288, 0, 288 + len(types))
    package = _chunk(0x200, header, types + names)
    return _chunk(2, struct.pack("<I", 1), values + package)


class AndroidStringsTests(unittest.TestCase):
    def test_unused_sdk_names_and_long_strings(self):
        long_string = "完整内容" * 3500
        result = dex_strings(_dex("okhttp3.example.Helper", literal=long_string))
        self.assertEqual(list(result), ["Lokhttp3/example/Helper;", long_string, "unused"])

    def test_dex_mutf8_nul_and_surrogate_pair(self):
        # Replace only the string payload, keeping the existing offsets intact.
        encoded = b"\xc0\x80\xed\xa0\xbd\xed\xb8\x80"
        dex = _dex(literal="abcdefgh").replace(b"\x08abcdefgh\0", _uleb(3) + encoded + b"\0")
        self.assertEqual(list(dex_strings(dex))[1], "\0😀")

    def test_v41_shared_data(self):
        data = bytearray(248)
        data.extend(b"\x05hello\0")
        for pos, size in ((0, 124), (124, len(data) - 124)):
            data[pos:pos + 8] = b"dex\n041\0"
            struct.pack_into("<III", data, pos + 32, size, 120, 0x12345678)
            struct.pack_into("<II", data, pos + 56, 1, pos + 120)
            struct.pack_into("<III", data, pos + 112, len(data), pos, 248)
        self.assertEqual(list(dex_strings(bytes(data))), ["hello", "hello"])

    def test_multilingual_and_styled_resources(self):
        words = ["日本語", "مرحبا", "你好" * 130, "", "🚀", "res/raw/test", "日本語"]
        self.assertEqual(list(resources_strings(_arsc(words))),
                         [("resources", item) for item in words] +
                         [("names", item) for item in ("string", "drawable", "title", "logo")])

    def test_binary_xml_utf8_utf16_and_long_length(self):
        for utf8 in (True, False):
            self.assertEqual(list(xml_strings(_binary(utf8))),
                             ["manifest", "package", "io.test", "versionCode", "application", "label"])
        words = ["好" * 70000, "📱"]
        self.assertEqual(list(xml_strings(_chunk(3, b"", _pool(words, False)))), words)

    def test_text_xml_attributes_and_mixed_content(self):
        text = '<a xmlns:p="urn:test" p:key="value">Hello<b>中文</b>world!</a>'
        for encoding in ("utf-8", "utf-16"):
            self.assertCountEqual(xml_strings(text.encode(encoding)),
                                  ["a", "p", "urn:test", "key", "value", "b", "中文", "Hello", "world!"])

    def test_plain_xml_preserves_long_tail_across_parser_buffers(self):
        tail = "尾" * 65536
        self.assertCountEqual(xml_strings(("<a>first<b/>" + tail + "</a>").encode()),
                              ["a", "first", "b", tail])

    def test_malformed_or_unsupported(self):
        bad_offset = bytearray(_dex())
        struct.pack_into("<I", bad_offset, 112, 0xFFFFFFFE)
        bad_pool = bytearray(_binary(True))
        struct.pack_into("<I", bad_pool, 36, 0xFFFFFFFF)
        for method, values in [
            (dex_strings, [b"", b"dex\n", _dex()[:-1], _dex().replace(b"039", b"099"), bad_offset,
                           _dex().replace(b"\x06unused", b"\x07unused")]),
            (xml_strings, [b"", b"\x03\0", bad_pool, _binary()[:-1], b"<bad>",
                           b'<!DOCTYPE x [<!ENTITY y "z">]><x>&y;</x>']),
            (resources_strings, [b"", _arsc(["a"])[:-1], _binary(), _arsc(["a"]).replace(
                b"\x01\x01a\0", b"\x01\x01a?")]),
        ]:
            for value in values:
                with self.subTest(method=method.__name__, size=len(value)), self.assertRaises(ValueError):
                    list(method(value))

    def test_safety_limits_are_reported(self):
        with patch("apkcompare.android_strings._MAX_BYTES", 10):
            for method, value in [(dex_strings, _dex()), (xml_strings, _binary()),
                                  (resources_strings, _arsc(["abcd", "efgh", "ijkl"]))]:
                with self.assertRaises(ValueError):
                    list(method(value))

    def test_examples(self):
        for apk, xml_count in (("tide.apk", 29), ("harbor.apk", 30)):
            with ZipFile(Path(__file__).resolve().parents[1] / "examples" / apk) as z:
                dex = list(dex_strings(z.read("classes.dex")))
                self.assertIn("/api/note/history", dex)
                self.assertEqual(Counter(k for k, _ in resources_strings(z.read("resources.arsc"))),
                                 Counter(resources=20, names=21))
                self.assertEqual(len(list(xml_strings(z.read("AndroidManifest.xml")))), xml_count)

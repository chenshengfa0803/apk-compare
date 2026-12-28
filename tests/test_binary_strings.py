import struct
import unittest

from apkcompare.binary_strings import binary_strings


def _unsigned(value):
    out = bytearray()
    while value >= 128:
        out.append(value & 127)
        value >>= 7
    out.append(value | 128)
    return bytes(out)


def _dart(items):
    sizes, payload = bytearray(), bytearray()
    for item in items:
        wide = any(ord(c) > 255 for c in item)
        raw = item.encode("utf-16-le" if wide else "latin-1")
        tag = _unsigned((len(raw) // (1 + wide)) * 2 + wide)
        sizes.extend(tag)
        payload.extend(tag + raw)
    body = b"\0" * 8 + b"0" * 32 + b"arm64\0" + _unsigned(7) * 6
    body += _unsigned(len(items)) + sizes + b"\x01\x02\x03" + payload
    return b"\xf5\xf5\xdc\xdc" + struct.pack("<Q", len(body) + 8) + body


def _kernel(items):
    data = b"\x90\xab\xcd\xef" + struct.pack(">I", 125)
    table = bytearray([len(items)])
    pool = bytearray()
    for item in items:
        pool.extend(item.encode("utf-8"))
        n = len(pool)
        if n < 128:
            table.append(n)
        elif n < 16384:
            table += struct.pack(">H", 0x8000 | n)
        else:
            table += struct.pack(">I", 0xc0000000 | n)
    index = len(data) + len(table) + len(pool)
    return data + table + pool + struct.pack(">6I", len(data), index, 0, 0, 0, index + 24)


def _hermes():
    plain = b"Note"
    wide = "星🌙".encode("utf-16-le")
    long = b"n" * 334
    pool = plain + wide + long
    entries = struct.pack("<5I", 4 << 24, 3 << 24 | 4 << 1 | 1, 255 << 24, 10, len(long))
    prefix = b"\0" * (16 + 4 + 4)
    header = bytearray(128)
    length = len(header) + len(prefix) + len(entries) + len(pool)
    struct.pack_into("<QI", header, 0, 0x1f1903c103bc1fc6, 96)
    struct.pack_into("<8I", header, 32, length, 0, 1, 1, 1, 3, 1, len(pool))
    return bytes(header) + prefix + entries + pool


def _elf(data):
    names = b"\0.shstrtab\0.text\0.rodata\0.dynstr\0"
    source = bytearray(b"\x7fELF\x02\x01".ljust(64 * 6, b"\0"))
    struct.pack_into("<Q", source, 40, 64)
    struct.pack_into("<3H", source, 58, 64, 5, 1)
    sections = [(b".shstrtab", 3, 0, names), (b".text", 1, 6, b"skip_instructions\0"),
                (b".rodata", 1, 2, data), (b".dynstr", 3, 2, b"\0Symbol\0")]
    for i, (key, typ, flags, content) in enumerate(sections, 2):
        struct.pack_into("<IIQQQQ", source, i * 64, names.index(key), typ, flags, 0, len(source), len(content))
        source.extend(content)
    return bytes(source)


class BinaryStringsTests(unittest.TestCase):
    def test_tagged_dart_clusters_preserve_boundaries_and_encodings(self):
        items = ["é", "中文", "مرحبا", "A\x00B\n", "🌙", "", "duplicate", "duplicate", "ü" * 400] * 20
        blob = _elf(_dart(["Dart VM"]) + _dart(items))
        self.assertEqual(list(binary_strings(blob, "flutter")), ["Dart VM", *items])

    def test_invalid_dart_table_does_not_emit_untagged_short_values(self):
        broken = bytearray(_dart(["x", "y", "z"]))
        broken[-2] = 0x80
        self.assertNotIn("x", binary_strings(bytes(broken), "flutter"))

    def test_kernel_reads_repeated_components_and_cumulative_offsets(self):
        values = ["", "x", "繁體中文", "مرحبا", "k" * 180, "羽" * 6000]
        self.assertCountEqual(binary_strings(_kernel(values) + _kernel(["live"]), "kernel"), values + ["live"])

    def test_hermes_strings_and_extended_lengths(self):
        self.assertEqual(list(binary_strings(_hermes(), "js")), ["Note", "星🌙", "n" * 334])

    def test_js_literals_decode_escapes_and_ignore_comments(self):
        source = r"""// 'ignored'
        const n = 'it\'s'; /* "ignored" */
        const words = ["\u4e2d\u6587", '\x61', '\ud83c\udf19', `مرحبا`, '', '\u{1f319}'];
        """
        self.assertEqual(list(binary_strings(source.encode(), "js")), ["it's", "中文", "a", "🌙", "مرحبا", "", "🌙"])

    def test_js_regex_does_not_consume_other_literals(self):
        source = rb"""let url=/https?:\/\//i; let mark=/['"]/; const s='hello'; let t=n/3; var u="world";"""
        self.assertEqual(list(binary_strings(source, "js")), ["hello", "world"])

    def test_native_elf_skips_code_and_preserves_occurrences(self):
        data = _elf(b"hello\0world\0hello\0" + "月光笔记".encode() + b"\0")
        self.assertEqual(list(binary_strings(data, "native")), ["hello", "world", "hello", "月光笔记", "Symbol"])

    def test_native_mixed_readable_data(self):
        data = b"hello\0"
        for value in ("中文", "测试素材", "مرحبا بالعالم", "plain"):
            data += value.encode("utf-16-le") + b"\0\0"
        data += "晚上好".encode() + b"\0"
        self.assertEqual(list(binary_strings(data, "native")), ["hello", "中文", "测试素材", "مرحبا بالعالم", "plain", "晚上好"])

    def test_native_long_unicode_text_not_shortened(self):
        text = "大海的颜色" * 512
        self.assertEqual(list(binary_strings(text.encode("utf-16-le") + b"\0\0", "native")), [text])

    def test_invalid_offsets_and_sizes_are_rejected(self):
        for kind, bad in (("kernel", _kernel(["abc"])[:-1]), ("js", _hermes()[:-12]),
                          ("native", _elf(b"bad")[:-1]), ("native", b"\x7fELF")):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                list(binary_strings(bad, kind))

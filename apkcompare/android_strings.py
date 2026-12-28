"""Read Android string tables without loading code, SDK tools or locale filters.

Yield table entries in index order (including duplicates and empty values).
Validate only the structures used here, not whole APKs. Format references:
https://source.android.com/docs/core/runtime/dex-format
AOSP frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h
"""
import io
import struct
from typing import Iterator
from xml.etree import ElementTree as ET

from .dex import _uleb


_MAX_STRING_BYTES = 16 * 1024 * 1024
_MAX_ENTRIES = 2_000_000
_MAX_BYTES = 256 * 1024 * 1024
_U32 = struct.Struct("<I").unpack_from
_U16 = struct.Struct("<H").unpack_from


def _check(ok):
    if not ok:
        raise ValueError("Android 字符串表格式异常、越界或超过安全读取上限")


class _Budget:
    """Limit total decoded input even when many indices alias the same value."""

    def __init__(self):
        self.remaining = _MAX_BYTES
        self.entries = _MAX_ENTRIES

    def count(self, n):
        self.entries -= n
        _check(self.entries >= 0)

    def take(self, n):
        self.remaining -= n
        _check(self.remaining >= 0 and n <= _MAX_STRING_BYTES)


def _utf8(raw, units):
    # DEX MUTF-8 stores NUL as C0 80 and encodes astral characters as pairs
    # of UTF-16 surrogates. Normalize valid pairs before serializing to UTF-8.
    text = raw.replace(b"\xc0\x80", b"\0").decode("utf-8", "surrogatepass")
    if text.isascii():
        _check(len(text) == units)
        return text
    utf16 = text.encode("utf-16-le", "surrogatepass")
    _check(len(utf16) == 2 * units)
    return utf16.decode("utf-16-le", "replace")


def dex_strings(data: bytes) -> Iterator[str]:
    """All string_ids per DEX, including unused literals, SDK and type names.

    Call for each classes*.dex. DEX 041 containers can share later string data
    across logical files and all offsets are relative to the physical file.
    """
    budget = _Budget()
    header = 0
    try:
        while True:
            _check(data[header:header + 4] == b"dex\n" and data[header + 7] == 0)
            version = data[header + 4:header + 7]
            size, hsize, endian = struct.unpack_from("<III", data, header + 32)
            _check(endian == 0x12345678 and hsize <= size <= len(data) - header)
            if version == b"041":
                _check(hsize == 120 and struct.unpack_from("<II", data, header + 112)
                       == (len(data), header))
                first_data = header + hsize
            else:
                _check(version in (b"035", b"037", b"038", b"039", b"040")
                       and header == 0 and hsize == 112 and size == len(data))
                first_data = _U32(data, 108)[0]
            count, table = struct.unpack_from("<II", data, header + 56)
            budget.count(count)
            if count:
                _check(table % 4 == 0 and header + hsize <= table <= len(data) - 4 * count)
                _check(header + hsize <= first_data < len(data))
            for pos in range(table, table + count * 4, 4):
                at = _U32(data, pos)[0]
                _check(first_data <= at < len(data))
                units, at = _uleb(data, at)
                _check(units <= _MAX_STRING_BYTES)
                end = data.find(b"\0", at, at + min(_MAX_STRING_BYTES, 3 * units) + 1)
                _check(end >= 0)
                budget.take(end - at)
                yield _utf8(data[at:end], units)
            header += size
            if header == len(data):
                break
    except (IndexError, struct.error, UnicodeError) as exc:
        raise ValueError("DEX 字符串表不完整或编码无效") from exc


def _chunk(data, at):
    kind, header, size = struct.unpack_from("<HHI", data, at)
    _check(8 <= header <= size <= len(data) - at)
    return kind, header, data[at:at + size]


def _children(data, start):
    while start < len(data):
        kind, header, part = _chunk(data, start)
        yield kind, header, part
        start += len(part)


def _len8(pool, at):
    n = pool[at]
    if n & 0x80:
        return ((n & 127) << 8) | pool[at + 1], at + 2
    return n, at + 1


def _pool(pool, header, budget):
    # ResStringPool_header. The two UTF-8 lengths count UTF-16 units and
    # encoded bytes respectively. Style spans sit after the string data.
    _check(header >= 28)
    count, styles, flags, base, style_at = struct.unpack_from("<5I", pool, 8)
    budget.count(count)
    if not count:
        _check(not styles and base <= len(pool))
        return
    stop = style_at or len(pool)
    _check((not styles or style_at) and header + 4 * (count + styles) <= base < stop <= len(pool))
    for pos in range(header, header + count * 4, 4):
        at = base + _U32(pool, pos)[0]
        _check(at < stop)
        if flags & 0x100:
            units, at = _len8(pool, at)
            size, at = _len8(pool, at)
            budget.take(size)
            _check(at + size < stop and pool[at + size] == 0)
            yield _utf8(bytes(pool[at:at + size]), units)
        else:
            units = _U16(pool, at)[0]
            at += 2
            if units & 0x8000:
                units = ((units & 32767) << 16) | _U16(pool, at)[0]
                at += 2
            size = 2 * units
            budget.take(size)
            _check(at + size + 2 <= stop and _U16(pool, at + size)[0] == 0)
            yield bytes(pool[at:at + size]).decode("utf-16-le", "replace")


def resources_strings(data: bytes) -> Iterator[tuple[str, str]]:
    """All global values and package type/key names, without resolving resource IDs."""
    budget = _Budget()
    try:
        kind, header, table = _chunk(memoryview(data), 0)
        _check(kind == 2 and header >= 12)
        packages = _U32(table, 8)[0]
        found = False
        for kind, header, part in _children(table, header):
            if kind == 1:
                found = True
                for value in _pool(part, header, budget):
                    yield "resources", value
            elif kind == 0x200:  # ResTable_package
                packages -= 1
                _check(header >= 284 and packages >= 0)
                for offset in (268, 276):  # typeStrings, keyStrings
                    at = _U32(part, offset)[0]
                    if not at:  # Inherited from a base package.
                        continue
                    _check(at >= header)
                    tag, pool_header, pool = _chunk(part, at)
                    _check(tag == 1)
                    for name in _pool(pool, pool_header, budget):
                        yield "names", name
        _check(found and packages == 0)
    except (IndexError, struct.error, UnicodeError) as exc:
        raise ValueError("resources.arsc 字符串表不完整或编码无效") from exc


def _plain_xml(data):
    _check(len(data) <= _MAX_STRING_BYTES)
    text = data.decode("utf-16" if data.startswith((b"\xfe\xff", b"\xff\xfe")) else "utf-8-sig")
    _check("<!DOCTYPE" not in text and "<!ENTITY" not in text and "\0" not in text)
    depth = 0
    previous = None
    budget = _Budget()
    for event, elem in ET.iterparse(io.StringIO(text), events=("start-ns", "start", "end")):
        # iterparse can return an end event before a long tail has been
        # consumed. Delay clearing its node until the next event.
        if previous is not None:
            if previous.tail and not previous.tail.isspace():
                budget.count(1)
                yield previous.tail
            previous.clear()
            previous = None
        if event == "start-ns":
            budget.count(2)
            yield from elem  # Namespace prefix and URI.
        elif event == "start":
            depth += 1
            _check(depth <= 256)
            budget.count(1 + 2 * len(elem.attrib))
            yield elem.tag.rsplit("}", 1)[-1]
            for key, value in elem.attrib.items():
                yield key.rsplit("}", 1)[-1]
                yield value
        else:
            depth -= 1
            if elem.text and not elem.text.isspace():
                budget.count(1)
                yield elem.text
            previous = elem


def xml_strings(data: bytes) -> Iterator[str]:
    """All AXML pool entries, or tag/attribute names and values in plain XML."""
    try:
        if not data.startswith(b"\x03\0"):
            yield from _plain_xml(data)
            return
        kind, header, xml = _chunk(memoryview(data), 0)
        found = False
        budget = _Budget()
        for kind, header, part in _children(xml, header):
            if kind == 1:
                found = True
                yield from _pool(part, header, budget)
        _check(found)
    except (LookupError, struct.error, ET.ParseError, UnicodeError) as exc:
        raise ValueError("XML 字符串表不完整或编码无效") from exc

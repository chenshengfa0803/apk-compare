"""Local string records, never executing code or resolving embedded references.

Structured readers preserve duplicates, short values, whitespace and empty
strings. Native data, unsupported Dart snapshots and plain JS are best-effort.
The caller owns inventory quotas and controls how sensitive text is presented.
"""
import re
import struct
from typing import Iterator


_DART = b"\xf5\xf5\xdc\xdc"
_KERNEL = b"\x90\xab\xcd\xef"
_HERMES = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"


def _check(condition):
    if not condition:
        raise ValueError("字符串表结构异常或超出范围")


def _regions(data):
    """ELF32/64 string tables and data only. Never treat instructions as text."""
    if not data.startswith(b"\x7fELF"):
        yield 0, len(data), False
        return
    _check(len(data) >= 52 and data[4] in (1, 2) and data[5] in (1, 2))
    endian = "<" if data[5] == 1 else ">"
    wide = data[4] == 2
    word = "Q" if wide else "I"
    ph, sh = struct.unpack_from(endian + word * 2, data, 32 if wide else 28)
    ps, pn, ss, sn, names = struct.unpack_from(endian + "5H", data, 54 if wide else 42)
    spans = []
    if sn:
        section = struct.Struct(endian + "II" + word * 4)
        _check(ss >= section.size and names < sn and sh + ss * sn <= len(data))
        base, length = section.unpack_from(data, sh + names * ss)[-2:]
        _check(base + length <= len(data))
        for at in range(sh, sh + ss * sn, ss):
            idx, typ, flags, _, pos, size = section.unpack_from(data, at)
            if not size or flags & 4 or typ not in (1, 3) or at == sh + names * ss:
                continue
            name = data[base + idx:base + min(idx + 32, length)].split(b"\0", 1)[0]
            if typ == 3 or not names or name.startswith((b".rodata", b".data", b".sdata", b".debug_str")):
                spans.append((pos, pos + size, typ == 3))
    elif pn:
        # Some stripped files retain only program headers.
        segment = struct.Struct(endian + ("IIQQQQ" if wide else "IIIIIII"))
        _check(ps >= segment.size and ph + ps * pn <= len(data))
        for at in range(ph, ph + ps * pn, ps):
            fields = segment.unpack_from(data, at)
            if wide:
                typ, flags, pos, _, _, size = fields
            else:
                typ, pos, _, _, size, _, flags = fields
            if typ == 1 and not flags & 1 and size:
                spans.append((pos, pos + size, False))
    end = 0
    for start, stop, table in sorted(spans):
        _check(stop <= len(data))
        if stop > end:
            yield max(start, end), stop, table
            end = stop


def _unsigned(data, i, end):
    # Dart snapshot varints use the high bit on the *last* byte.
    n = 0
    for shift in range(0, 35, 7):
        _check(i < end)
        b = data[i]
        i += 1
        n |= (b & 127) << shift
        if b >= 128:
            return n, i
    raise ValueError("无效的 Dart 长度")


def _dart_table(data, start, end):
    """Find a compact clustered Dart snapshot's allocation and fill tables.

    The allocation table and inline strings independently encode each length
    and width. Require agreement across every entry before emitting any value.
    """
    _check(start + 52 < end)
    length, = struct.unpack_from("<Q", data, start + 4)
    end = min(end, start + 4 + length)
    nul = data.find(b"\0", start + 52, min(end, start + 16384))
    _check(nul >= 0)
    pos = nul + 1
    # Base/object/cluster counts, instructions length and offset, first class tag.
    for _ in range(6):
        _, pos = _unsigned(data, pos, end)
    count, table = _unsigned(data, pos, end)
    _check(0 < count <= (end - table) // 2)
    pattern = bytearray()
    pos = table
    total = 0
    for i in range(count):
        value, after = _unsigned(data, pos, end)
        size = (value >> 1) * (1 + (value & 1))
        total += size + after - pos
        _check(total <= end - after)
        # A short fixed-width prefix locates the fill table after other classes.
        if i < 12:
            pattern += re.escape(data[pos:after]) + b".{%d}" % size
        pos = after
    match = re.compile(bytes(pattern), re.DOTALL).search(data, pos, end)
    _check(match and match.start() + total <= end)
    begin = at = match.start()
    pos = table
    for _ in range(count):
        value, after = _unsigned(data, pos, end)
        _check(data.startswith(data[pos:after], at))
        at += after - pos + (value >> 1) * (1 + (value & 1))
        pos = after
    return begin, at


def _dart(data, start, end):
    while start < end:
        value, start = _unsigned(data, start, end)
        wide = value & 1
        stop = start + (value >> 1) * (1 + wide)
        yield data[start:stop].decode("utf-16-le" if wide else "latin-1", "replace")
        start = stop


def _kernel_uint(data, pos, end):
    # Kernel UInt30 uses 1, 2 or 4 big-endian bytes.
    _check(pos < end)
    first = data[pos]
    if first < 128:
        return first, pos + 1
    size = 2 if first < 192 else 4
    _check(pos + size <= end)
    return int.from_bytes(data[pos:pos + size], "big") & ((1 << (8 * size - 2)) - 1), pos + size


def _kernel(data):
    # Debug kernel blobs can concatenate multiple independently indexed files.
    end = len(data)
    while end:
        _check(end >= 20)
        libraries, size = struct.unpack_from(">II", data, end - 8)
        start = end - size
        index = end - 8 - 4 * (libraries + 1)
        _check(0 <= start < index - 12 and data.startswith(_KERNEL, start))
        table, boundary = struct.unpack_from(">II", data, index - 12)
        table += start
        boundary += start
        _check(start < table < boundary <= index - 12)
        count, offsets = _kernel_uint(data, table, boundary)
        _check(count <= boundary - offsets)
        pos = offsets
        previous = 0
        for _ in range(count):
            offset, pos = _kernel_uint(data, pos, boundary)
            _check(previous <= offset <= boundary - pos)
            previous = offset
        _check(pos + previous == boundary)
        previous = 0
        for _ in range(count):
            offset, offsets = _kernel_uint(data, offsets, pos)
            yield data[pos + previous:pos + offset].decode("utf-8", "replace")
            previous = offset
        end = start


def _hermes(data):
    # Modern Hermes HBC: fixed 128-byte header, 16-byte function headers,
    # kind and identifier tables, compact entries, overflow entries, storage.
    _check(len(data) >= 128)
    end, _, functions, kinds, identifiers, count, large, size = struct.unpack_from("<8I", data, 32)
    entries = 128 + functions * 16 + (kinds + identifiers) * 4
    overflow = entries + count * 4
    pool = overflow + large * 8
    _check(pool + size <= end <= len(data))
    budget = len(data) * 8
    for pos in range(entries, overflow, 4):
        entry, = struct.unpack_from("<I", data, pos)
        wide, offset, length = entry & 1, (entry >> 1) & 0x7fffff, entry >> 24
        if length == 255:
            _check(offset < large)
            offset, length = struct.unpack_from("<II", data, overflow + offset * 8)
        stop = offset + length * (1 + wide)
        budget -= stop - offset
        _check(stop <= size and budget >= 0)
        yield data[pool + offset:pool + stop].decode("utf-16-le" if wide else "utf-8", "replace")


_TOKEN = re.compile(r"""//|/\*|[/"'`]""")
_REGEX_CHAR = re.compile(r"[\\\[\]/\n\r]")
_ESCAPE = re.compile(r"\\(u\{[\da-fA-F]{1,6}\}|u[\da-fA-F]{4}|x[\da-fA-F]{2}|\r\n|.)", re.S)


def _unescape(match):
    code = match[1]
    if len(code) > 1 and code[0] in "ux":
        return chr(int(code[1:].strip("{}"), 16))
    return {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v",
            "0": "\0", "\n": "", "\r": "", "\r\n": ""}.get(code, code)


def _regex_end(text, begin):
    # Common Metro bundles contain /['"]/ and escaped URLs on very long lines.
    # Do not mistake the regex's last escaped slash for a line comment.
    left = begin - 2
    while left >= 0 and text[left].isspace():
        left -= 1
    if left >= 0 and text[left] not in "([=,:;!&|{?~^>" and text[max(left - 5, 0):left + 1] != "return":
        return begin
    pos = begin
    bracket = False
    while True:
        hit = _REGEX_CHAR.search(text, pos)
        if not hit or hit[0] in "\r\n":
            return begin
        pos = hit.end()
        if hit[0] == "\\":
            pos += 1
        elif hit[0] == "/" and not bracket:
            return pos
        elif hit[0] != "/":
            bracket = hit[0] == "["


def _js(data):
    # A lexical reader, not a JS interpreter. Treat templates as raw literals.
    text = data.decode("utf-8-sig")
    i = 0
    while True:
        token = _TOKEN.search(text, i)
        if not token:
            return
        delim = token[0]
        i = token.end()
        if delim == "/":
            i = _regex_end(text, i)
            continue
        if delim in ("//", "/*"):
            closer = "\n" if delim == "//" else "*/"
            at = text.find(closer, i)
            if at < 0:
                return
            i = at + len(closer)
            continue
        begin = i
        while True:
            stop = text.find(delim, i)
            if stop < 0:
                return
            i = stop + 1
            at = stop
            while at > begin and text[at - 1] == "\\":
                at -= 1
            if (stop - at) % 2 == 0:
                break
        value = text[begin:stop]
        if "\\" in value:
            value = _ESCAPE.sub(_unescape, value)
            value = value.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")
        yield value


# In native binaries there is no reliable universal string index. Restrict raw
# scans to plausible text, with stronger checks for ambiguous UTF-16 pairs.
_UTF8 = re.compile(rb"[\t\n\r -~\x80-\xf4]{4,}")
_UNIT = rb"(?:[\t\n\r -~]\x00|.[\x01-\x09\x20-\x33\x4e-\x9f\xac-\xdf])"
_WIDE = re.compile(rb"(?:\A|(?<=\0))(?:\xff\xfe)?" + _UNIT + rb"{2}", re.S)
# Bound each regex match to avoid a backtracking frame per UTF-16 code unit.
_MORE = re.compile(_UNIT + rb"{1,256}", re.S)
_NARROW_PREFIX = re.compile(rb"[ -~]{4,}\0")
_WORD = re.compile(r"[^\W_]{2}")
_COMMON = re.compile(r"[ -~\u2000-\u206f\u3000-\u303f\uff01-\uffef]+")
_LANGUAGE = re.compile(r"[\u00a0-\u00ff]+|[\u0370-\u052f]+|[\u0600-\u06ff]+|[\u0900-\u097f]+|"
                       r"[\u3040-\u30ff\u4e00-\u9fff]+|[\uac00-\ud7af]+")


def _wide_value(body, is_elf):
    if is_elf and len(body) < 8 and not body.startswith(b"\xff\xfe"):
        return None
    try:
        text = body.decode("utf-8")
        if not re.search(rb"(?:[ -~]\0){2}", body) and text.replace("\0", "").isprintable():
            # Prefer a coherent all-CJK UTF-16 run over a coincidental mixed
            # UTF-8 sequence of ASCII and unrelated non-Latin code points.
            if body.isascii() or not text[0].isascii() or not re.fullmatch(r"[\u4e00-\u9fff]{3,}", body.decode("utf-16-le", "replace")):
                return None
    except UnicodeDecodeError:
        pass
    value = body.decode("utf-16-le", "replace").removeprefix("\ufeff")
    if not value.isprintable() or not _WORD.search(value):
        return None
    # Reject runs of unrelated scripts that often arise from native data arrays.
    if not value.isascii():
        letters = _COMMON.sub("", value)
        if not _LANGUAGE.fullmatch(letters) or (is_elf and len(letters) < 2):
            return None
    return value


def _narrow(data, start, end):
    for match in _UTF8.finditer(data, start, end):
        lo, hi = match.span()
        if hi < end and data[hi] != 0 and lo > start and data[lo - 1] != 0:
            continue
        try:
            value = match[0].decode("utf-8")
        except UnicodeDecodeError:
            continue
        if (value.isprintable() or all(c.isprintable() or c in "\t\n\r" for c in value)) and _WORD.search(value):
            yield value


def _raw(data, start, end):
    cursor = start
    is_elf = data.startswith(b"\x7fELF")
    while True:
        match = _WIDE.search(data, cursor, end)
        if not match:
            break
        lo, hi = match.span()
        # Otherwise consecutive ASCII C strings look deceptively like CJK.
        prefix = _NARROW_PREFIX.match(data, lo, end)
        if prefix:
            cursor = prefix.end()
            continue
        while True:
            more = _MORE.match(data, hi, end)
            if not more:
                break
            hi = more.end()
        cursor = hi
        if hi != end and not data.startswith(b"\0\0", hi):
            continue
        if is_elf and lo % 2:
            continue
        value = _wide_value(data[lo:hi], is_elf)
        if value is not None:
            yield from _narrow(data, start, lo)
            yield value
            start = hi + 2
            cursor = start
    yield from _narrow(data, start, end)


def binary_strings(data: bytes, kind: str) -> Iterator[str]:
    """Emit source records, with no deduplication, truncation or sampling."""
    _check(len(data) <= 192 * 1024 * 1024)
    if kind == "kernel" and data.startswith(_KERNEL):
        yield from _kernel(data)
        return
    if kind == "js":
        if data.startswith(_HERMES):
            yield from _hermes(data)
            return
        if b"\0" not in data:
            yield from _js(data)
            return
    for start, end, table in _regions(data):
        if table:
            # ELF symbol names are declared strings, not source literals.
            if kind == "native":
                for item in re.compile(rb"[^\0]+").finditer(data, start, end):
                    if item.end() < end:
                        yield item[0].decode("utf-8", "replace")
            continue
        if kind == "flutter":
            pos = data.find(_DART, start, end)
            found = False
            while pos >= 0:
                next_pos = data.find(_DART, pos + 4, end)
                try:
                    bounds = _dart_table(data, pos, next_pos if next_pos >= 0 else end)
                except ValueError:
                    pass
                else:
                    yield from _dart(data, *bounds)
                    found = True
                pos = next_pos
            if found:
                continue
        yield from _raw(data, start, end)

"""Raw local-only string inventory, independent of the similarity decision.

Rows preserve exact Unicode text. Occurrences are counts of extracted records,
not references in code. A source is an APK member plus its extraction method.
"""
import csv
import io
import json
import re
import struct
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Optional

from .android_strings import dex_strings, resources_strings, xml_strings
from .binary_strings import binary_strings

MIB = 1024 * 1024
MAX_FILE = 192 * MIB
MAX_INPUT = 1024 * MIB
MAX_UNIQUE = 750_000
MAX_BYTES = 64 * MIB
MAX_LINKS = 3_000_000

LABELS = {
    "flutter": "Flutter · libapp.so", "kernel": "Flutter · 调试内核",
    "dex": "DEX 字符串池", "resources": "资源表 · 值", "names": "资源表 · 名称",
    "xml": "清单与 XML", "assets": "文本与配置", "js": "JS 与应用包",
    "native": "其他原生库",
}
TEXT_SUFFIXES = {".txt", ".md", ".csv", ".tsv", ".json", ".arb", ".jsonl", ".webmanifest",
                 ".properties", ".html", ".htm", ".css", ".toml", ".yaml", ".yml", ".ini",
                 ".cfg", ".conf", ".sql", ".svg", ".strings", ".plist", ".proto", ".lua",
                 ".map", ".version", ".textproto", ".jsbundle.txt"}


# These are review cues, never proof of real credentials or observed traffic.
# Only counts leave the inventory for the recommendations section.
_REVIEW = {
    "credential": re.compile(
        r"-----BEGIN (?:RSA |OPENSSH |EC |DSA |ENCRYPTED )?PRIVATE KEY-----"
        r"|https?://[^\s/:@]{1,100}:[^\s/@]{4,120}@"
        r"|\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|password)[\"']?\s{0,4}[:=]\s{0,4}[\"']?[\w.+/-]{16,}",
        re.I),
    "cleartext": re.compile(
        r"\bhttp://(?!(?:localhost|127\.|0\.0\.0\.0|10\.0\.2\.2|www\.w3\.org|schemas\.android\.com|"
        r"xml\.org|www\.apache\.org|example\.(?:org|com|net)|java\.sun\.com|ns\.adobe\.com|"
        r"schemas\.xmlsoap\.org|www\.xml\.org|www\.iana\.org|www\.opensource\.org|www\.gnu\.org))"
        r"(?:[\w-]+\.)+[a-z0-9-]{2,63}(?:[:/?]|$)", re.I),
    "debug": re.compile(r"(?:file://)?/(?:Users|home)/[^/\s]+/(?:[^/\s]+/){1,20}[^/\s]+\.(?:dart|kt|java|cc|cpp|c|h|swift)\b"),
}


def string_kind(name: str, flutter: bool) -> Optional[str]:
    lower = name.lower()
    if lower.endswith(".dex"):
        return "dex"
    if name == "resources.arsc":
        return "resources"
    if lower.endswith(".xml"):
        return "xml"
    if flutter and lower.endswith("/libapp.so"):
        return "flutter"
    if lower == "assets/flutter_assets/kernel_blob.bin":
        return "kernel"
    if lower.endswith(".so"):
        return "native"
    if lower.endswith((".js", ".mjs", ".jsbundle", ".bundle", ".hbc")):
        return "js"
    suffix = PurePosixPath(lower).suffix
    if suffix in TEXT_SUFFIXES or (not suffix and lower.startswith(("assets/", "res/raw/", "meta-inf/services/"))):
        return "assets"
    return None


def _valid_text(value):
    # JSON escape sequences may contain unpaired UTF-16 surrogates.
    try:
        value.encode("utf-8")
        return value
    except UnicodeEncodeError:
        return value.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")


def _asset_values(name, payload):
    extension = PurePosixPath(name.lower()).suffix
    if payload.startswith((b"\xfe\xff", b"\xff\xfe")):
        text = payload.decode("utf-16")
    elif b"\x00" in payload:
        if not extension:
            return  # e.g. binary data with no extension
        raise ValueError("binary asset")
    else:
        try:
            text = payload.decode("utf-8-sig")
        except UnicodeDecodeError:
            if not extension:
                return
            if extension != ".properties":
                raise
            text = payload.decode("latin-1")
    if extension in (".json", ".jsonl", ".arb", ".webmanifest", ".map"):
        # Decode each quoted token just once. This retains repeated keys, nested
        # values, whitespace and escaped Unicode without loading a second tree.
        i = 0
        while True:
            i = text.find('"', i)
            if i < 0:
                break
            try:
                value, i = json.decoder.scanstring(text, i + 1)
            except ValueError:
                raise ValueError("invalid JSON string")
            yield _valid_text(value)
    elif extension in (".csv", ".tsv"):
        for row in csv.reader(io.StringIO(text, newline=""), delimiter="," if extension == ".csv" else "\t"):
            yield from row
    elif extension == ".properties":
        for line in text.splitlines():
            if line and not line.lstrip().startswith(("#", "!")):
                yield from re.split(r"\s*[:=]\s*", line, maxsplit=1)
    else:
        yield from text.splitlines()


class _Capacity(Exception):
    pass


@dataclass
class Inventory:
    enabled: bool = True
    values: dict = field(default_factory=dict)
    sources: dict = field(default_factory=dict)
    skipped: list = field(default_factory=list)
    input_bytes: int = 0
    text_bytes: int = 0
    links: int = 0
    full: bool = False

    def request(self, name, size, flutter):
        if not self.enabled:
            return None
        kind = string_kind(name, flutter)
        if kind is None:
            return None
        if self.full:
            self.skipped.append((name, "达到字符串容量上限"))
        elif size > MAX_FILE or self.input_bytes + size > MAX_INPUT:
            self.skipped.append((name, "超出字符串文件读取上限"))
        else:
            self.input_bytes += size
            return kind
        return None

    def add(self, text, source):
        # Each APK member is ingested once. All entries of each source are
        # contiguous, even when the same string occurs in many XML files.
        entry = self.values.get(text)
        if entry is not None:
            if entry[-2] == source:
                entry[-1] += 1
                return
        if self.links >= MAX_LINKS:
            raise _Capacity
        if entry is None:
            size = len(text.encode("utf-8"))
            if len(self.values) >= MAX_UNIQUE or self.text_bytes + size > MAX_BYTES:
                raise _Capacity
            self.text_bytes += size
            self.values[text] = [source, 1]
        else:
            entry.extend((source, 1))
        self.links += 1

    def read(self, kind, name, payload):
        if not self.enabled:
            return
        source = self.sources.setdefault((kind, name), len(self.sources))
        try:
            if kind == "resources":
                for group, value in resources_strings(payload):
                    key = self.sources.setdefault((group, name), len(self.sources))
                    self.add(value, key)
                return
            if kind == "dex":
                stream = dex_strings(payload)
            elif kind == "xml":
                stream = xml_strings(payload)
            elif kind == "assets":
                stream = _asset_values(name, payload)
            else:
                stream = binary_strings(payload, kind)
            for value in stream:
                self.add(value, source)
        except _Capacity:
            self.full = True
            self.skipped.append((name, "达到字符串容量上限，文件仅部分读取"))
        except (ValueError, IndexError, OverflowError, struct.error, csv.Error):
            self.skipped.append((name, "格式或编码无法完整解析"))


def _summary(left, right, common, left_total, right_total):
    union = left + right - common
    return dict(left=left, right=right, common=common, union=union, only_a=left - common,
                only_b=right - common, occurrences_a=left_total, occurrences_b=right_total,
                ratio=(common / union if left and right else None))


def compare_strings(a: Inventory, b: Inventory):
    """Return all distinct strings with source IDs and occurrence counts on both sides."""
    if not a.enabled or not b.enabled:
        return None
    sources = sorted(a.sources.keys() | b.sources.keys())
    ids = {source: index for index, source in enumerate(sources)}
    maps = [[ids[source] for source in inventory.sources] for inventory in (a, b)]
    groups = [source[0] for source in sources]
    by_kind = {key: [0, 0, 0, 0, 0] for key in LABELS if key in groups}
    rows = []
    totals = [0, 0]
    common = 0
    review = [dict.fromkeys(_REVIEW, 0), dict.fromkeys(_REVIEW, 0)]
    flagged = {key: [] for key in _REVIEW}
    for value in sorted(a.values.keys() | b.values.keys()):
        left, right = [], []
        seen = {}
        for side, inventory, counts in ((0, a, left), (1, b, right)):
            raw = inventory.values.get(value)
            if not raw:
                continue
            lookup = maps[side]
            for i in range(0, len(raw), 2):
                idx, number = lookup[raw[i]], raw[i + 1]
                counts.extend((idx, number))
                totals[side] += number
                kind = groups[idx]
                by_kind[kind][3 + side] += number
                seen[kind] = seen.get(kind, 0) | (1 << side)
        for group, mask in seen.items():
            stats = by_kind[group]
            if mask & 1:
                stats[0] += 1
            if mask & 2:
                stats[1] += 1
            if mask == 3:
                stats[2] += 1
        if left and right:
            common += 1
        if len(value) >= 10:
            for key, expression in _REVIEW.items():
                if expression.search(value):
                    flagged[key].append(len(rows))
                    if left:
                        review[0][key] += 1
                    if right:
                        review[1][key] += 1
        rows.append((value, left, right))
    return dict(summary=_summary(len(a.values), len(b.values), common, *totals),
                groups={k: dict(label=LABELS[k], **_summary(*counts)) for k, counts in by_kind.items()},
                sources=sources, rows=rows, skipped=[a.skipped, b.skipped], review=review, flagged=flagged)


def string_metric(inventory):
    summary = inventory["summary"]
    return dict(key="strings", title="全部字符串", left=summary["left"], right=summary["right"],
                common=summary["common"], ratio=summary["ratio"], matched=False,
                rule="", thin=False, samples=[], hint="按原文精确匹配，含第三方依赖，仅供参考。")

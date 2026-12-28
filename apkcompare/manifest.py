"""Manifest evidence from Android XML, with optional local SDK enrichment."""

import io
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import threading
from xml.etree import ElementTree as ET


_ANDROID = "http://schemas.android.com/apk/res/android"
_COMPONENTS = {"activity", "activity-alias", "provider", "receiver", "service"}
_NONE = 0xFFFFFFFF
_MANIFEST_LIMIT = 8 * 1024 * 1024


def _guard(condition):
    if not condition:
        raise ValueError("invalid or oversized manifest")


def _pool(data, header):
    """Read a ResStringPool lazily. Android uses different length encodings for UTF-8/16."""
    _guard(header >= 28)
    count, _, flags, start, styles = struct.unpack_from("<5I", data, 8)
    stop = styles or len(data)
    _guard(header + count * 4 <= start <= stop <= len(data))
    cache = {}
    budget = len(data) * 2

    def string(index):
        nonlocal budget
        if index == _NONE:
            return ""
        if index in cache:
            return cache[index]
        _guard(index < count)
        at = start + struct.unpack_from("<I", data, header + index * 4)[0]
        if flags & 0x100:
            at += 2 if data[at] & 0x80 else 1  # UTF-16 code units
            size = data[at]
            at += 1
            if size & 0x80:
                size = ((size & 0x7F) << 8) | data[at]
                at += 1
            encoding = "utf-8"
        else:
            size = struct.unpack_from("<H", data, at)[0]
            at += 2
            if size & 0x8000:
                size = ((size & 0x7FFF) << 16) | struct.unpack_from("<H", data, at)[0]
                at += 2
            size *= 2
            encoding = "utf-16-le"
        budget -= size
        _guard(at + size <= stop and budget >= 0 and size <= 65536)
        cache[index] = bytes(data[at:at + size]).decode(encoding, "replace")
        return cache[index]

    return string


def _binary_nodes(blob):
    """Yield only the element paths and attributes needed for static comparison."""
    data = memoryview(blob)
    kind, offset, total = struct.unpack_from("<HHI", data)
    _guard(kind == 3 and 8 <= offset <= total <= len(data))
    string = None
    stack = []
    while offset < total:
        kind, header, size = struct.unpack_from("<HHI", data, offset)
        _guard(8 <= header <= size <= total - offset)
        part = data[offset:offset + size]
        offset += size
        if kind == 1:
            string = _pool(part, header)
        elif kind == 0x102:  # RES_XML_START_ELEMENT_TYPE
            _guard(string and header >= 16 and len(stack) < 64)
            _, name, first, stride, count = struct.unpack_from("<IIHHH", part, header)
            _guard(first >= 20 and stride >= 20 and header + first + count * stride <= size)
            stack.append(string(name))
            attrs = {}
            for i in range(count):
                pos = header + first + i * stride
                ns, key, raw, _, _, typ, value = struct.unpack_from("<IIIHBBI", part, pos)
                if string(ns) not in ("", _ANDROID):
                    continue
                if typ == 3:
                    text = string(value)
                elif typ in (1, 7):
                    text = f"@0x{value:08x}"
                elif raw != _NONE:
                    text = string(raw)
                else:
                    text = str(value)
                attrs[string(key)] = text
            yield tuple(stack), attrs
        elif kind == 0x103:
            _guard(string and stack and stack.pop() == string(struct.unpack_from("<I", part, header + 4)[0]))
    _guard(not stack)


def _text_nodes(blob):
    # Text manifests are useful for fixtures and exported development builds.
    encoding = "utf-16" if blob.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    source = blob.decode(encoding)
    _guard("<!DOCTYPE" not in source and "<!ENTITY" not in source and "\x00" not in source)
    stack = []
    for event, elem in ET.iterparse(io.StringIO(source), events=("start", "end")):
        if event == "start":
            _guard(len(stack) < 64)
            stack.append(elem.tag)
            yield tuple(stack), {k.removeprefix("{" + _ANDROID + "}"): v for k, v in elem.attrib.items()}
        else:
            elem.clear()
            stack.pop()


def _read_manifest(blob):
    _guard(0 < len(blob) <= _MANIFEST_LIMIT)
    nodes = _binary_nodes(blob) if blob.startswith(b"\x03\x00") else _text_nodes(blob)
    result = dict(package="", version_name="", version_code="", label="", min_sdk="", target_sdk="",
                  split="", permissions=set(), components=set(), schemes=set(), requires_splits=False)
    budget = _MANIFEST_LIMIT
    for i, (path, attrs) in enumerate(nodes):
        budget -= sum(len(k) + len(v) for k, v in attrs.items())
        _guard(i < 50000 and budget >= 0 and path[0] == "manifest")
        tag = path[-1]
        name = attrs.get("name", "")
        if len(path) == 1:
            _guard(i == 0)
            result.update(package=attrs.get("package", ""), version_name=attrs.get("versionName", ""),
                          version_code=attrs.get("versionCode", ""), split=attrs.get("split", ""))
            result["requires_splits"] = bool(attrs.get("requiredSplitTypes")) or attrs.get(
                "isSplitRequired", "").lower() in ("true", "1", "4294967295")
        elif path == ("manifest", "uses-sdk"):
            result.update(min_sdk=attrs.get("minSdkVersion", ""), target_sdk=attrs.get("targetSdkVersion", ""))
        elif len(path) == 2 and tag in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m") and name:
            result["permissions"].add(name)
        elif path == ("manifest", "application"):
            result["label"] = attrs.get("label", "")
        elif len(path) == 3 and path[1] == "application" and tag in _COMPONENTS and name:
            package = result["package"]
            if package and name.startswith(package + "."):
                name = name[len(package):]
            elif "." not in name:
                name = "." + name
            result["components"].add(tag + ":" + name)
        elif len(path) == 5 and path[1] == "application" and path[2] in _COMPONENTS and path[3:] == ("intent-filter", "data"):
            if attrs.get("scheme"):
                result["schemes"].add(attrs["scheme"])
    _guard(result["package"])
    return result


def _tool(name):
    direct = shutil.which(name)
    if direct:
        return direct
    roots = [os.getenv(k) for k in ("ANDROID_HOME", "ANDROID_SDK_ROOT")]
    roots.extend([Path.home() / "Library/Android/sdk", Path.home() / "Android/Sdk",
                  Path.home() / "AppData/Local/Android/Sdk"])

    def version(folder):
        match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", folder.name)
        return tuple(map(int, match.groups())) if match else (0,)

    for root in roots:
        if not root:
            continue
        for folder in sorted((Path(root) / "build-tools").glob("*"), key=version, reverse=True):
            exe = shutil.which(name, path=str(folder))
            if exe:
                return exe
    return None


def _run(exe, *args, limit=1024 * 1024):
    """Capture SDK output without ever passing APK names to a shell."""
    command = [exe, *args]
    flags = 0
    if os.name == "nt":
        flags = subprocess.CREATE_NO_WINDOW
        # Android SDK supplies apksigner.bat. Invoke its JAR directly so even
        # paths containing cmd.exe metacharacters remain literal arguments.
        if Path(exe).suffix.lower() in {".cmd", ".bat"}:
            jar = Path(exe).parent / "lib" / "apksigner.jar"
            java = shutil.which("java.exe")
            if not java and os.environ.get("JAVA_HOME"):
                java = str(Path(os.environ["JAVA_HOME"]) / "bin" / "java.exe")
            if not java or Path(exe).stem.lower() != "apksigner" or not jar.is_file():
                raise ValueError("SDK tool unavailable")
            command = [java, "-Dfile.encoding=UTF-8", "-jar", str(jar), *args]
    with subprocess.Popen(command, creationflags=flags, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        timer = threading.Timer(45, process.kill)
        timer.start()
        try:
            raw = process.stdout.read(limit + 1)
            if len(raw) > limit:
                process.kill()
                raise ValueError("SDK output too long")
            if process.wait() != 0:
                raise ValueError("SDK tool failed")
            return raw.decode("utf-8", "replace")
        finally:
            timer.cancel()


def _resource_table(output):
    names, values, references = set(), {}, {}
    key = None
    for line in output.splitlines():
        if line.startswith("    resource "):
            key = None
            match = re.match(r"    resource (0x[0-9a-fA-F]+) ([^\s/]+/\S+)", line)
            if match:
                ref, name = match.groups()
                names.add(name)
                if name.startswith("string/"):
                    key = name[7:]
                    references["@" + ref.lower()] = key
        elif key and line.startswith('      () "') and line.endswith('"'):
            value = line[10:-1]
            if 0 < len(value) <= 4096:
                values[key] = value
    return names, values, references


def _enrich(path, result, binary):
    aapt = _tool("aapt2")
    if not aapt:
        result["warnings"].append("未找到 aapt2，未读取 Android 资源表。")
    elif binary:
        try:
            output = _run(aapt, "dump", "resources", str(path), limit=32 * 1024 * 1024)
            names, strings, refs = _resource_table(output)
            result.update(resource_names=names, resources=strings)
            for field in ("label", "version_name"):
                value = result[field]
                if value in refs:
                    result[field] = strings.get(refs[value], value)
        except (OSError, ValueError):
            result["warnings"].append("未能读取 Android 资源表，可能缺失、损坏或超过处理上限。")

    if binary and (not result["package"] or result["label"].startswith("@") or result["version_name"].startswith("@")):
        badging = aapt or _tool("aapt")
        if badging:
            try:
                text = _run(badging, "dump", "badging", str(path))
                for field, pattern in (("package", r"^package: name='([^']+)'"),
                                       ("version_name", r"^package: .*?versionName='([^']+)'"),
                                       ("version_code", r"^package: .*?versionCode='([^']+)'"),
                                       ("label", r"^application-label:'(.*)'"),
                                       ("min_sdk", r"^(?:minSdkVersion|sdkVersion):'([^']+)'"),
                                       ("target_sdk", r"^targetSdkVersion:'([^']+)'")):
                    match = re.search(pattern, text, re.M)
                    if match and (not result[field] or result[field].startswith("@")):
                        result[field] = match.group(1)
            except (OSError, ValueError):
                pass
    unresolved = [field for field in ("label", "version_name") if result[field].startswith("@")]
    if unresolved:
        result["warnings"].append("应用名称或版本引用了未解析的资源。")
        for field in unresolved:
            result[field] = ""


def _verify(path, result):
    signer = _tool("apksigner")
    if not signer:
        result["warnings"].append("未找到 apksigner，无法验证签名。")
        return
    try:
        output = _run(signer, "verify", "--print-certs", str(path))
    except (OSError, ValueError):
        result["warnings"].append("签名未能验证，可能未签名、签名无效或本机 SDK / Java 不可用。")
        return
    result["certs"] = {value.lower() for value in re.findall(
        r"^Signer #\d+ certificate SHA-256 digest: ([0-9a-fA-F]{64})\r?$", output, re.M)}
    if not result["certs"]:
        result["warnings"].append("apksigner 未返回可用的签名证书指纹。")
    elif re.search(r"^Signer #\d+ certificate DN: .*\bCN=Android Debug\b", output, re.M):
        result["debug_signer"] = True
        result["warnings"].append("签名证书名称含 Android Debug，调试签名不能证明发布主体相同。")


def inspect_apk(path: Path, manifest: bytes) -> dict:
    """Return static metadata, with missing evidence kept distinct from mismatches."""
    path = Path(path).absolute()
    result = dict(certs=set(), warnings=[], debug_signer=False, resources={}, resource_names=set())
    try:
        result.update(_read_manifest(manifest))
    except (ValueError, IndexError, struct.error, ET.ParseError, LookupError):
        result.update(package="", version_name="", version_code="", label="", min_sdk="", target_sdk="",
                      split="", permissions=set(), components=set(), schemes=set(), requires_splits=False)
        result["warnings"].append("无法完整解析 AndroidManifest.xml，包信息或组件可能缺失。")
    if result["requires_splits"] or result["split"]:
        result["warnings"].append("清单标记了拆分安装包，单个 APK 可能缺少代码或资源。")
    _enrich(path, result, manifest.startswith(b"\x03\x00"))
    _verify(path, result)
    return result

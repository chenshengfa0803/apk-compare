"""Read-only inventory and feature extraction. APK payloads are never executed."""
import hashlib
import re
import zipfile
import struct
from xml.etree import ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from . import images
from .dex import analyze_dex
from .strings import Inventory
from .manifest import inspect_apk, _binary_nodes, _text_nodes

MIB = 1024 * 1024
MAX_IMAGE_COUNT = 1000
MAX_IMAGE_BYTES = 64 * MIB
DEX = re.compile(r"classes(?:[0-9]+)?\.dex\Z")
IMAGE = (".png", ".jpg", ".jpeg", ".webp")
DART = re.compile(rb'package:([a-zA-Z_][\w]{0,80})/([a-zA-Z0-9_./-]{1,240}?\.dart)')
APP_DIR = re.compile(r'^(?:features?|screens?|pages?|views?|presentation|models?|controllers?|repositories|providers|services?|data|domain|app|business|routes?|modules?)/')
URL = re.compile(rb'https?://([\w.-]{4,120})(?::\d{1,5})?(/[\w./{}:-]{0,160})?', re.I)
ROUTE = re.compile(rb'/(?:[A-Za-z0-9_-]{1,35}/){1,7}[A-Za-z][A-Za-z0-9_-]{1,50}')
KEY = re.compile(rb'[a-z][a-z0-9]{1,25}(?:_[a-z][a-z0-9]{1,25}){2,6}')
VENDOR_HOSTS = ("google.com", "googleapis.com", "gstatic.com", "w3.org", "schemas.android.com",
                "android.com", "github.com", "dart.dev", "flutter.dev", "pub.dev", "apache.org",
                "mozilla.org", "example.com", "firebaseio.com", "facebook.com", "xml.org")
SYSTEM_PREFIX = ("abc_", "mtrl_", "android", "material_", "common_google_", "firebase_",
                 "google_", "fcm_", "gcm_", "exo_", "appcompat_", "status_bar_", "com_facebook_",
                 "flutter_", "app_name", "default_web_client_id", "project_id", "play_store_",
                 "call_notification_", "common_open_on_phone", "common_signin_", "copy_toast_msg",
                 "fallback_menu_item_", "not_set", "preference_copied", "ucrop_", "notification_",
                 "v7_preference_", "bottomsheet_", "character_counter_", "password_toggle_",
                 "error_icon_", "clear_text_", "searchview_", "chip_", "side_sheet_", "fab_",
                 "icon_content_", "clockface_", "shimmer_", "m3_", "accessibility_")
RUNTIME_ASSETS = ("assets/dexopt/", "assets/flutter_assets/fonts/", "assets/flutter_assets/shaders/",
                  "assets/flutter_assets/packages/cupertino_icons/", "assets/flutter_assets/packages/country_flags/",
                  "assets/flutter_assets/packages/flag/", "assets/flutter_assets/packages/flutter_",
                  "assets/flutter_assets/packages/record_web/", "assets/flutter_assets/packages/wakelock",
                  "assets/webkit/", "assets/com/")
SKIP_NAMES = {"vm_snapshot_data", "isolate_snapshot_data", "notices.z", "assetmanifest.bin", "assetmanifest.json", "fontmanifest.json",
              "nativeassetsmanifest.json", "license", "license.txt", "notices", "flutter_assets.d"}
BUNDLES = ("assets/index.android.bundle", "assets/flutter_assets/kernel_blob.bin",
           "assets/index.bundle", "assets/main.jsbundle")
SKIP_DART = {"flutter", "flutter_test", "get", "google_fonts", "http", "bloc", "dio",
             "provider", "material", "go_router", "riverpod", "firebase_core", "intl"}
MAX_FEATURES = 40000


def opaque(value: bytes) -> str:
    # The decision metrics use digests, independent of the optional string inventory.
    return hashlib.sha256(value).hexdigest()[:24]


def file_digest(path: Path) -> str:
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(MIB), b""):
            sha.update(chunk)
    return sha.hexdigest()


def classify(path: str) -> str:
    low = path.lower()
    if path == "AndroidManifest.xml" or path == "resources.arsc":
        return "清单与资源表"
    if DEX.fullmatch(path):
        return "DEX"
    if low.endswith(".so"):
        return "原生库"
    if low.endswith(IMAGE):
        return "图片"
    if path.startswith("assets/"):
        return "素材与数据"
    if path.startswith("res/"):
        return "资源"
    if path.startswith("META-INF/"):
        return "签名与元数据"
    return "其他"


def is_content(path: str, size: int) -> bool:
    low = path.lower()
    return (size >= 128 and low.startswith("assets/") and not low.startswith(RUNTIME_ASSETS)
            and low.rsplit("/", 1)[-1] not in SKIP_NAMES and low not in BUNDLES
            and not low.endswith((".js", ".map", ".dex", ".ttf", ".otf", ".so", ".dill",
                                  ".prof", ".profm", ".pak", ".snapshot", ".bundle")))


def app_bundle(path: str, flutter: bool) -> bool:
    return path in BUNDLES or (flutter and bool(re.fullmatch(r"lib/[^/]+/libapp\.so", path)))


@dataclass
class Scan:
    meta: dict
    files: dict = field(default_factory=dict)  # path -> (hash, size)
    features: dict = field(default_factory=lambda: defaultdict(set))
    images: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)
    incomplete: bool = False
    strings: Inventory = field(default_factory=Inventory)

    def warn(self, message, partial=False):
        if message not in self.warnings:
            self.warnings.append(message)
        self.incomplete |= partial

    def add_secret(self, kind, value):
        values = self.features[kind]
        if len(values) < MAX_FEATURES:
            values.add(opaque(value))
        else:
            self.warn("部分特征达到采样上限。", True)

    def route(self, path):
        path = path.split(b"?", 1)[0].split(b"#", 1)[0].rstrip(b"/")
        if (ROUTE.fullmatch(path) and len(path) >= 7 and not path.startswith(
                (b"/assets/", b"/data/", b"/storage/", b"/sdcard/", b"/android/", b"/system/",
                 b"/proc/", b"/res/", b"/com/", b"/dev/", b"/java/", b"/src/", b"/lib/"))):
            self.add_secret("routes", path)

    def literals(self, data: bytes, binary=False):
        # Embedded data is searched only for narrowly defined patterns. Bare route-like
        # constants are restricted to string boundaries to avoid matching source paths.
        for match in URL.finditer(data):
            host, path = match.groups()
            host = host.lower().decode("ascii").strip(".")
            if "." in host and not any(host == x or host.endswith("." + x) for x in VENDOR_HOSTS):
                self.add_secret("hosts", host.encode())
                if path:
                    self.route(path)
        if not binary:
            self.route(data)
            if KEY.fullmatch(data) and not data.startswith((b"android_", b"google_", b"firebase_")):
                self.add_secret("keys", data)
        else:
            for match in re.finditer(rb'''(?:^|[\x00-\x1f"'\x7f-\xff])(/[a-zA-Z0-9_/-]{6,150})(?=[\x00-\x20"'?\x7f-\xff]|$)''', data):
                self.route(match[1])
            for match in re.finditer(rb'(?<![A-Za-z0-9_])[a-z][a-z0-9]{1,25}(?:_[a-z][a-z0-9]{1,25}){2,6}(?![A-Za-z0-9_])', data):
                self.add_secret("keys", match[0])

    def dart(self, data, asset_packages):
        for match in DART.finditer(data):
            module, path = (value.decode("ascii") for value in match.groups())
            if module in SKIP_DART or module.startswith(("flutter_", "firebase_")) or module.endswith(
                    ("_sdk", "_platform_interface", "_plus", "_android", "_ios", "_web", "_plugin")):
                continue
            if (APP_DIR.match(path) or (module in asset_packages and not path.startswith("src/"))):
                # Normalize only the package prefix. Keep relative paths to inspect matches.
                if len(self.features["dart"]) >= MAX_FEATURES:
                    self.warn("Dart 路径达到采样上限。", True)
                    break
                self.features["dart"].add(path)

    def dex(self, data):
        try:
            result = analyze_dex(data, self.meta["package"])
        except (ValueError, IndexError, OverflowError):
            self.warn("部分 DEX 无法解析，已跳过该文件的方法提取。", True)
            return
        for key in ("methods", "classes", "package_methods", "sdks"):
            values = self.features[key]
            for value in sorted(result.get(key, ())):
                if len(values) >= 250000:
                    self.warn("部分 DEX 特征超过采样上限。", True)
                    break
                values.add(value)
        for key in ("candidate_classes", "total_classes", "package_classes"):
            self.meta[key] += result.get(key, 0)
        for message in result["warnings"]:
            self.warn(message, True)
        scope = "package_strings" if self.meta["tech"] in ("Flutter", "React Native") else "strings"
        for text in sorted(result[scope]):
            if len(text) <= 1024:
                self.literals(text.encode("utf-8", "replace"))

    def layout(self, payload):
        # Hash the view hierarchy, ignoring packaged resource IDs and text values.
        try:
            nodes = _binary_nodes(payload) if payload.startswith(b"\x03\x00") else _text_nodes(payload)
            tree = hashlib.sha256()
            count = 0
            for path, _ in nodes:
                count += 1
                if count > 5000 or len(path[-1]) > 512:
                    raise ValueError
                tree.update(f"{len(path)}/{path[-1]}\n".encode())
            if count >= 3:
                self.features["layouts"].add(tree.hexdigest())
        except (ValueError, IndexError, ET.ParseError, struct.error):
            self.warn("部分布局无法识别，仅保留文件摘要。")

    def resources(self, resource_values):
        for name, value in resource_values.items():
            if name.startswith(SYSTEM_PREFIX) or re.search(r'key|token|secret|appid|app_id|client_id', name, re.I):
                continue
            value = " ".join(value.split())
            if not 6 <= len(value) <= 300:
                continue
            if value.startswith(("http://", "https://", "/")):
                self.literals(value.encode())
            elif (sum(x.isalpha() for x in value) >= 5 and
                  not re.fullmatch(r"[A-Za-z0-9_./+=:-]+", value)):
                self.add_secret("texts", value.encode("utf-8", "replace"))


def validate(archive):
    entries = archive.infolist()
    by_name = {i.filename: i for i in entries}
    if len(entries) > 80000 or sum(i.file_size for i in entries) > 4096 * MIB:
        raise ValueError("APK 超过安全读取上限（8 万项或解压后 4 GiB）。")
    if len(by_name) != len(entries):
        raise ValueError("APK 存在重名条目，无法可靠比较。")
    if any(i.flag_bits & 1 or len(i.filename) > 1024 for i in entries):
        raise ValueError("不支持加密 ZIP 或超长文件名。")
    manifest = by_name.get("AndroidManifest.xml")
    if not manifest or manifest.is_dir() or not 0 < manifest.file_size <= 8 * MIB:
        raise ValueError("找不到有效的 AndroidManifest.xml。请传入独立 APK，不支持 AAB、APKS 或 XAPK。")
    raw = archive.read(manifest)
    if not (raw.startswith(b"\x03\x00") or b"<manifest" in raw[:4096]):
        raise ValueError("AndroidManifest.xml 格式异常，无法识别为 APK。")
    return raw


def scan(path: Path, pictures: bool = True, progress: Callable = lambda _: None, *, strings: bool = True) -> Scan:
    path = path.expanduser().resolve()
    if not path.is_file():
        raise ValueError(f"找不到 APK 文件：{path}")
    stat = path.stat()
    if stat.st_size > 2048 * MIB:
        raise ValueError("APK 文件超过 2 GiB。")
    progress("读取 APK 清单并验证签名")
    with zipfile.ZipFile(path) as archive:
        raw = validate(archive)
        metadata = inspect_apk(path, raw)
        warnings = metadata.pop("warnings", [])
        resources = metadata.pop("resources", {})
        features = defaultdict(set)
        for key in ("permissions", "components", "schemes", "resource_names"):
            features[key] = set(metadata.pop(key, []))
        names = archive.namelist()
        flutter = any(p.startswith("assets/flutter_assets/") or p.endswith("/libflutter.so") for p in names)
        rn = any(p.endswith(("index.android.bundle", "libreactnative.so", "libhermes.so")) for p in names)
        kind = "Flutter" if flutter else "React Native" if rn else "Android / 其他"
        metadata.update(name=path.name, sha256=file_digest(path), size=stat.st_size, tech=kind,
                        abis=sorted({p.split("/")[1] for p in names if p.startswith("lib/") and p.endswith(".so")}),
                        candidate_classes=0, total_classes=0, package_classes=0, dex_count=0,
                        images_seen=0, images_read=0, bundles=0)
        metadata["certs"] = sorted(metadata.get("certs", []))
        result = Scan(metadata, warnings=warnings, features=features, strings=Inventory(enabled=strings))
        result.resources(resources)
        for marker, name in (("/libflutter.so", "Flutter"), ("/libreactnative.so", "React Native"),
                             ("/libImSDK.so", "Tencent IM"), ("/libagora-rtc-sdk.so", "Agora"),
                             ("/libunity.so", "Unity"), ("/libhermes.so", "Hermes")):
            if any(p.startswith("lib/") and p.endswith(marker) for p in names):
                features["sdks"].add(name)
        if not metadata.get("package"):
            result.warn("无法确定包名，身份判断受限。", True)
        if metadata.get("split") or metadata.get("requires_splits"):
            result.warn("这是单个拆分 APK，缺少完整应用上下文。", True)
        asset_packages = {p.split("/")[3] for p in names if p.startswith("assets/flutter_assets/packages/") and len(p.split("/")) >= 5}
        progress("提取代码、资源和字符串原文" if strings else "计算文件摘要并提取代码与资源特征")
        image_bytes = 0
        sampled_bundles = set()
        sampled_bytes = 0
        for info in sorted(archive.infolist(), key=lambda x: x.filename):
            if info.is_dir():
                continue
            name, size = info.filename, info.file_size
            dex, bundle = DEX.fullmatch(name) is not None, app_bundle(name, flutter)
            img = name.lower().endswith(IMAGE)
            if img:
                metadata["images_seen"] += 1
            layout = name.startswith("res/layout") and name.endswith(".xml") and size <= MIB
            sample_img = (pictures and images.AVAILABLE and img and size <= 4 * MIB and
                          image_bytes + size <= MAX_IMAGE_BYTES and metadata["images_read"] < MAX_IMAGE_COUNT)
            # For universal APKs, scan literals of one ABI per bundle name.
            key = name.rsplit("/", 1)[-1]
            code = dex or (bundle and key not in sampled_bundles)
            if code and (size > (160 if bundle else 96) * MIB or sampled_bytes + size > 256 * MIB):
                result.warn("部分大型代码文件只计算摘要，未提取内部特征。", True)
                code = False
            payload = None
            kind = result.strings.request(name, size, flutter)
            if code or sample_img or layout or kind:
                payload = archive.read(info)
                digest = hashlib.sha256(payload).hexdigest()
            else:
                sha = hashlib.sha256()
                with archive.open(info) as member:
                    for chunk in iter(lambda: member.read(MIB), b""):
                        sha.update(chunk)
                digest = sha.hexdigest()
            result.files[name] = (digest, size)
            if kind:
                result.strings.read(kind, name, payload)
            if dex:
                metadata["dex_count"] += 1
                features["dex_files"].add(digest)
                if code:
                    result.dex(payload)
            if bundle:
                metadata["bundles"] += 1
                if size >= 65536:
                    features["bundles"].add(digest)
                if code:
                    sampled_bundles.add(key)
                    if flutter:
                        result.dart(payload, asset_packages)
                    result.literals(payload, True)
            if code:
                sampled_bytes += size
            if sample_img:
                image_bytes += size
                metadata["images_read"] += 1
                vector = images.fingerprint(payload)
                if vector is not None:
                    result.images[name] = vector
            if is_content(name, size):
                features["assets"].add(digest)
            if img and size >= 128:
                features["pictures"].add(digest)
            if name.endswith(".so"):
                features["native"].add(digest)
            if layout:
                result.layout(payload)
        if result.strings.skipped:
            result.warn(f"字符串提取有 {len(result.strings.skipped)} 个文件受限，具体原因见“全部字符串”。")
        if (flutter or rn) and not metadata["bundles"]:
            result.warn("未找到跨平台应用主代码文件，可能只提供了基础包。", True)
        if not metadata["dex_count"] and not metadata["bundles"]:
            result.warn("未发现常规 DEX 或应用主代码文件。", True)
        if metadata["images_seen"] > metadata["images_read"]:
            if not pictures or not images.AVAILABLE:
                result.warn("近似图片匹配已关闭或缺少 Pillow，文件内容比对仍有效。")
            else:
                result.warn("部分图片超出采样限制，仅比较文件内容。")
        metadata["images_valid"] = len(result.images)
        metadata["entries"] = len(result.files)
        after = path.stat()
        if (stat.st_size, stat.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            raise ValueError("分析期间输入文件有变动，请等待构建结束后重试。")
        return result

"""Static DEX 035–040 candidate features. Never execute bytecode or resolve references.

See https://source.android.com/docs/core/runtime/{dex-format,dalvik-bytecode}.
Only referenced const-string literals are collected. Neither an unrecognized
namespace nor a matching method shape establishes authorship or semantics.
"""
import hashlib
import struct

# A prefix filter can remove named libraries, but cannot unmix R8-repackaged code.
_LIBRARY = tuple(prefix + "." for prefix in """
android androidx androidsupport com.android dalvik java javax sun j$ kotlin kotlinx
org.jetbrains org.intellij org.chromium org.apache org.conscrypt org.bouncycastle
org.json org.xml org.xmlpull org.w3c org.checkerframework com.google com.squareup
okhttp3 okio retrofit2 dagger io.reactivex org.reactivestreams com.bumptech
com.airbnb.lottie com.fasterxml com.facebook com.instagram com.twitter
io.flutter io.agora io.fabric io.sentry io.grpc io.netty io.realm io.branch
io.reactivex.rxjava3 com.tencent com.alibaba com.alipay com.bytedance com.ss.android
com.huawei com.xiaomi com.umeng com.adjust com.appsflyer com.onesignal
com.amplitude com.mixpanel com.applovin com.unity3d com.chartboost com.ironsource
com.yalantis com.it_nomads com.baseflow com.tekartik com.llfbandit xyz.luan
com.getkeepsafe com.amap com.baidu com.netease.nim cn.jpush cn.jiguang
org.reactnative com.reactnative com.swmansion com.caverock com.bumptech.glide
""".split())

# Preserve recognizable dependencies for a separate, non-scoring inventory.
_SDK_PACKAGES = {
    "com.google.firebase.": "Firebase", "com.google.android.gms.": "Google Play services",
    "com.google.android.exoplayer2.": "ExoPlayer", "androidx.media3.": "Media3",
    "com.facebook.react.": "React Native", "com.facebook.appevents.": "Facebook App Events",
    "com.airbnb.lottie.": "Lottie", "com.bumptech.glide.": "Glide", "com.adjust.sdk.": "Adjust",
    "com.appsflyer.": "AppsFlyer", "com.applovin.": "AppLovin", "com.tencent.imsdk.": "Tencent IM",
    "com.tencent.qcloud.tim.": "Tencent IM", "com.umeng.": "友盟", "com.unity3d.player.": "Unity",
    "io.agora.": "Agora", "io.flutter.": "Flutter", "io.sentry.": "Sentry",
    "okhttp3.": "OkHttp", "retrofit2.": "Retrofit", "io.reactivex.": "RxJava",
    "com.squareup.moshi.": "Moshi", "com.google.gson.": "Gson", "com.huawei.hms.": "Huawei HMS",
}

# Instruction widths, in 16-bit code units. Zero marks a reserved opcode.
_WIDTHS = bytearray(256)
for _size, _ranges in (
    (1, [(0, 1), (4, 4), (7, 7), (10, 0x12), (0x1D, 0x1E), (0x21, 0x21),
         (0x27, 0x28), (0x7B, 0x8F), (0xB0, 0xCF)]),
    (2, [(2, 2), (5, 5), (8, 8), (0x13, 0x13), (0x15, 0x16), (0x19, 0x1A),
         (0x1C, 0x1C), (0x1F, 0x20), (0x22, 0x23), (0x29, 0x29),
         (0x2D, 0x3D), (0x44, 0x6D), (0x90, 0xAF), (0xD0, 0xE2), (0xFE, 0xFF)]),
    (3, [(3, 3), (6, 6), (9, 9), (0x14, 0x14), (0x17, 0x17), (0x1B, 0x1B),
         (0x24, 0x26), (0x2A, 0x2C), (0x6E, 0x72), (0x74, 0x78), (0xFC, 0xFD)]),
    (4, [(0xFA, 0xFB)]),
    (5, [(0x18, 0x18)]),
):
    for _first, _last in _ranges:
        _WIDTHS[_first:_last + 1] = bytes([_size]) * (_last - _first + 1)

# Normalize alternate encodings introduced by register allocation or pool order.
_NORMAL = bytearray(range(256))
for _first, _last in ((1, 3), (4, 6), (7, 9), (0x12, 0x15), (0x16, 0x19),
                       (0x1A, 0x1B), (0x24, 0x25), (0x28, 0x2A),
                       (0xFA, 0xFB), (0xFC, 0xFD)):
    _NORMAL[_first:_last + 1] = bytes([_first]) * (_last - _first + 1)
_NORMAL[0x74:0x79] = bytes(range(0x6E, 0x73))
_NORMAL[0xB0:0xD0] = bytes(range(0x90, 0xB0))

_U32 = struct.Struct("<I").unpack_from
_U16 = struct.Struct("<H").unpack_from


def _uleb(data, at):
    value = 0
    for shift in range(0, 35, 7):
        byte = data[at]
        at += 1
        value |= (byte & 127) << shift
        if byte < 128 and value < 1 << 32:
            return value, at
    raise ValueError("DEX 的变长整数超出范围")


def _payload_width(data, at):
    kind = data[at + 1]
    size = _U16(data, at + 2)[0]
    if kind == 1:  # packed-switch
        return 4 + 2 * size
    if kind == 2:  # sparse-switch
        return 2 + 4 * size
    if kind == 3 and size in (1, 2, 4, 8):  # fill-array-data
        return 4 + (size * _U32(data, at + 4)[0] + 1) // 2
    raise ValueError("DEX 数据指令格式异常")


def _scan_code(data, start, end, refs):
    tokens = bytearray()
    at = start
    while at < end:
        op = data[at]
        width = _WIDTHS[op]
        if op == 0:
            if data[at + 1]:
                width = _payload_width(data, at)
        elif not width:
            raise ValueError("DEX 含有不支持的指令")
        else:
            if op == 0x1A or op == 0x1B:
                index = (_U16 if op == 0x1A else _U32)(data, at + 2)[0]
                refs.add(index)
                if len(refs) > 65536:
                    raise ValueError("DEX 引用的字符串过多")
            tokens.append(_NORMAL[op])
        at += width * 2
    if at != end:
        raise ValueError("DEX 指令越界")
    if len(tokens) >= 12 and len(set(tokens)) >= 5:
        return hashlib.blake2s(tokens, digest_size=16).hexdigest()
    return None


class _Dex:
    def __init__(self, data):
        if (len(data) < 112 or data[:4] != b"dex\n" or data[7] != 0
                or data[4:7] not in (b"035", b"037", b"038", b"039", b"040")):
            raise ValueError("DEX 文件头或版本不受支持")
        if struct.unpack_from("<III", data, 32) != (len(data), 112, 0x12345678):
            raise ValueError("DEX 文件大小、头长度或字节序异常")
        self.data = data
        self.strings, self.str_off = self.table(56, 4, 2_000_000)
        self.types, self.type_off = self.table(64, 4, 65535)
        self.fields, _ = self.table(80, 8, 65536)
        self.methods, _ = self.table(88, 8, 65536)
        self.classes, self.class_off = self.table(96, 32, self.types)
        self.data_off = _U32(data, 108)[0]
        if self.classes and not 112 <= self.data_off < len(data):
            raise ValueError("DEX 数据区位置异常")
        # Aggregate budgets also bound adversarial aliasing of large code items.
        self.units_left = 8_000_000
        self.name_bytes_left = 4 * 1024 * 1024

    def table(self, position, stride, limit):
        count, offset = struct.unpack_from("<II", self.data, position)
        if count > limit or (count and (offset < 112 or offset % 4
                                        or offset + count * stride > len(self.data))):
            raise ValueError("DEX 索引表异常或超限")
        return count, offset

    def text(self, index, limit):
        if index >= self.strings:
            raise ValueError("DEX 字符串索引越界")
        at = _U32(self.data, self.str_off + index * 4)[0]
        if at < self.data_off:
            raise ValueError("DEX 字符串位置异常")
        length, at = _uleb(self.data, at)
        if length > limit:
            return None
        end = self.data.find(b"\0", at, at + 3 * length + 1)
        if end < 0:
            raise ValueError("DEX 字符串不完整")
        raw = self.data[at:end].replace(b"\xc0\x80", b"\0")
        try:
            s = raw.decode("utf-8", "surrogatepass")
        except UnicodeDecodeError as exc:
            raise ValueError("DEX 字符串编码异常") from exc
        if not s.isascii():
            s = s.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")
        return s

    def class_name(self, at):
        tid = _U32(self.data, at)[0]
        if tid >= self.types:
            raise ValueError("DEX 类索引越界")
        desc = self.text(_U32(self.data, self.type_off + 4 * tid)[0], 1024)
        if not desc or not desc.startswith("L") or not desc.endswith(";"):
            raise ValueError("DEX 类名格式异常或过长")
        self.name_bytes_left -= len(desc.encode("utf-8"))
        if self.name_bytes_left < 0:
            raise ValueError("DEX 类名数据超限")
        return desc[1:-1].replace("/", ".")

    def scan_class(self, at, signatures, refs):
        if not at:
            return
        if at < self.data_off:
            raise ValueError("DEX 类数据位置异常")
        data = self.data
        static, at = _uleb(data, at)
        instance, at = _uleb(data, at)
        direct, at = _uleb(data, at)
        virtual, at = _uleb(data, at)
        self.fields -= static + instance
        self.methods -= direct + virtual
        if self.fields < 0 or self.methods < 0:
            raise ValueError("DEX 类成员数量异常")
        for _ in range((static + instance) * 2):
            _, at = _uleb(data, at)
        for _ in range(direct + virtual):
            _, at = _uleb(data, at)  # method_idx_diff
            _, at = _uleb(data, at)  # access_flags
            code, at = _uleb(data, at)
            if not code:  # abstract/native
                continue
            if code < self.data_off or code % 4:
                raise ValueError("DEX 方法位置异常")
            count = _U32(data, code + 12)[0]
            end = code + 16 + 2 * count
            self.units_left -= count
            if self.units_left < 0 or end > len(data):
                raise ValueError("DEX 方法数据越界或超出分析上限")
            sig = _scan_code(data, code + 16, end, refs)
            if sig:
                signatures.add(sig)


def _analyze(data, package):
    dex = _Dex(data)
    named, methods, app_methods = set(), set(), set()
    sdks = set()
    refs, app_refs = set(), set()
    candidates = app_classes = 0
    for at in range(dex.class_off, dex.class_off + 32 * dex.classes, 32):
        name = dex.class_name(at)
        own = bool(package and name.startswith(package + "."))
        leaf = name.rsplit(".", 1)[-1].split("$", 1)[0]
        if not own and name.startswith(_LIBRARY):
            for prefix, sdk in _SDK_PACKAGES.items():
                if name.startswith(prefix):
                    sdks.add(sdk)
                    break
            continue
        if leaf in ("R", "BR", "BuildConfig", "Manifest", "DataBinderMapperImpl",
                    "GeneratedPluginRegistrant") or ".databinding." in name:
            continue
        candidates += 1
        app_classes += int(own)
        # Short R8 identifiers and synthetic lambdas overlap by chance.
        if len(leaf) >= 4 and "$$" not in name and not leaf.isdigit():
            named.add("@" + name[len(package):] if own else name)
        dex.scan_class(_U32(data, at + 24)[0], app_methods if own else methods,
                       app_refs if own else refs)

    strings, app_strings = set(), set()
    budget = 4 * 1024 * 1024
    skipped = False
    # Give the declared app namespace priority within the literal budget.
    for idx in sorted(app_refs) + sorted(refs - app_refs):
        if len(strings) >= 32768 or budget <= 0:
            skipped = True
            break
        text = dex.text(idx, 4096)
        if text is None:
            skipped = True
            continue
        if text:
            budget -= len(text.encode("utf-8"))
            strings.add(text)
            if idx in app_refs:
                app_strings.add(text)
    return {
        "classes": named, "sdks": sdks,
        "methods": methods | app_methods, "package_methods": app_methods,
        "strings": strings, "package_strings": app_strings,
        "total_classes": dex.classes, "candidate_classes": candidates,
        "package_classes": app_classes,
        "warnings": ["部分 DEX 字符串过长或超出数量限制，已跳过。"] if skipped else [],
    }


def analyze_dex(data: bytes, package: str) -> dict:
    """Return candidate features plus an exact application-ID namespace subset.

    Classes prefixed with "@." have the app ID removed. Fingerprints omit
    operands, branch targets, NOPs, payloads, and trivial opcode sequences.
    This reads the necessary DEX structures only; it is not a file verifier.
    """
    try:
        return _analyze(data, package)
    except (struct.error, IndexError) as exc:
        raise ValueError("DEX 不完整或数据偏移越界") from exc

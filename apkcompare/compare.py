"""Explainable pairwise comparison. Missing data never counts as a match."""
from collections import Counter, defaultdict, deque
from datetime import datetime

from .images import match_images
from .strings import compare_strings, string_metric
from .advice import recommendations
from .scan import Scan, classify

# Key, label, description. Thresholds are intentionally conservative heuristics.
METRICS = {
    "package_methods": ("应用包名下的方法", "限定在清单包名下，比较去除操作数的非平凡 DEX 指令序列。混淆或源码命名空间不同会降低覆盖。"),
    "dart": ("Dart 模块路径", "从 Flutter 主代码文件筛选候选业务目录或带素材的模块，去掉包名前缀。路径重合不等于方法实现相同。"),
    "bundles": ("跨平台代码文件", "比较至少 64 KiB 的 libapp.so、Flutter 调试内核或 React Native 主包的完整摘要。不同 CPU 架构会影响结果。"),
    "assets": ("应用素材", "按内容比较 assets 下至少 128 字节的文件，过滤部分字体、框架资源和生成清单，去重后计算。仍可能含通用素材。"),
    "routes": ("疑似业务路径", "提取路径形式的字符串，去掉查询参数并仅保留摘要。路径也可能来自本地文件或依赖，无法证明实际发起过请求。"),
    "texts": ("默认资源文案", "比较筛选后的 Android 默认语言文案，按内容归一化后去重。过滤常见框架资源、配置键和短文案。"),
    "sdks": ("框架与 SDK", "通过常见的 DEX 类名前缀和原生库文件名识别。混淆可能隐藏标识，存在依赖不代表实际调用。"),
    "dex_files": ("DEX 完整内容", "比较所有 classes*.dex 的文件摘要，包含依赖。所有 DEX 完全相同且两侧均有至少 12 个候选方法时，Android 应用提示复核。"),
    "methods": ("候选 DEX 方法", "过滤部分已知库与生成类，忽略寄存器、常量和跳转目标。混淆的 SDK 仍可能保留，仅作旁证。"),
    "classes": ("候选类名", "过滤常见依赖及过短的类名，使用 @ 替换应用包名前缀。"),
    "hosts": ("域名线索", "只统计代码或资源中可识别的网址域名，过滤常见公共地址，以摘要展示。"),
    "keys": ("多段标识符", "形如 user_note_created 的字符串。可能来自 SDK、业务字段或配置，无法断定存储用途。"),
    "pictures": ("图片原始内容", "比较 PNG、JPG、JPEG 及 WebP 的完整内容摘要，忽略不足 128 字节的文件。近似图单独列出。"),
    "layouts": ("布局层级", "对 res/layout* 中至少三个节点的 XML 视图树比较控件类型和层级，忽略属性值。"),
    "native": ("原生库内容", "按 .so 的完整摘要比较，包含第三方库及引擎。仅作旁证。"),
    "resource_names": ("资源名称", "Android 资源表中的类型和名称，含依赖项。"),
    "components": ("清单组件", "比较 Activity、Service、Receiver、Provider 等，统一应用自身包名前缀。"),
    "permissions": ("权限声明", "清单申请的权限名称，包括依赖自动合并项。"),
    "schemes": ("链接协议", "组件在 intent-filter 中声明的 URI scheme。"),
}
PRIVATE = {"routes", "keys", "texts", "hosts", "methods", "package_methods", "layouts"}
PRIMARY = ("package_methods", "dart", "bundles", "assets", "routes", "texts")
RULES = {
    "package_methods": (12, .55), "dart": (12, .55), "bundles": (1, 0),
    "assets": (10, .60), "routes": (4, .55), "texts": (10, .60),
}


def metric(key, a, b):
    title, description = METRICS[key]
    x, y = a.features[key], b.features[key]
    common = x & y
    union_count = len(x) + len(y) - len(common)
    # No samples on one side: distinguish missing observations from disjoint observed sets.
    ratio = len(common) / union_count if x and y else None
    matched = False
    rule = ""
    if key in RULES:
        n, threshold = RULES[key]
        matched = bool(ratio is not None and len(common) >= n and ratio >= threshold)
        rule = f"共有 ≥ {n} 项" + (f"，重合度 ≥ {threshold:.0%}" if threshold else "")
    limit = 300 if key in ("components", "permissions", "schemes", "sdks") else 12

    def sample(values):
        names = sorted(values)[:limit]
        if key in PRIVATE:
            return ["#" + s[:16] for s in names]
        if key in ("assets", "bundles", "pictures", "native", "dex_files"):
            return ["SHA-256 · " + s[:16] for s in names]
        return [s[:300] for s in names]

    return dict(key=key, title=title, hint=description, left=len(x), right=len(y),
                common=len(common), ratio=ratio, matched=matched, rule=rule,
                thin=key in RULES and min(len(x), len(y)) < RULES[key][0],
                samples=[sample(common), sample(x - y), sample(y - x)])


def file_changes(a, b):
    rows = []
    left, right = a.files, b.files
    # File diff rows are compact to keep HTML small, even for thousands of entries.
    def add(kind, x, y):
        h1, s1 = left.get(x, ("", None))
        h2, s2 = right.get(y, ("", None))
        rows.append([kind, classify(x or y), x, y, s1, s2, h1, h2])

    for path in sorted(left.keys() & right.keys()):
        add("相同" if left[path] == right[path] else "已修改", path, path)
    available = defaultdict(deque)
    for path in sorted(right.keys() - left.keys()):
        available[right[path]].append(path)
    for path in sorted(left.keys() - right.keys()):
        candidates = available[left[path]]
        # Pair repeated hashes deterministically, without implying the history is known.
        if candidates and left[path][1]:
            add("同内容异名", path, candidates.popleft())
        else:
            add("仅 A", path, "")
    for items in available.values():
        for path in items:
            add("仅 B", "", path)
    order = ["已修改", "同内容异名", "仅 A", "仅 B", "相同"]
    rows.sort(key=lambda r: (order.index(r[0]), r[2] or r[3]))
    counts = Counter(r[0] for r in rows)
    return rows, {key: counts[key] for key in order}


def approximate(a, b):
    # Exclude exact content matches regardless of path before attempting perceptual matches.
    def unmatched(scan, other):
        hashes = {other.files[k][0] for k in other.images}
        return {k: v for k, v in scan.images.items() if scan.files[k][0] not in hashes}
    return match_images(unmatched(a, b), unmatched(b, a))


def judge(a, b, metrics):
    x, y = a.meta, b.meta
    hits = {key for key, m in metrics.items() if m["matched"]}
    code = hits & {"package_methods", "dart", "bundles"}
    content = hits & {"assets", "routes", "texts"}
    same_dex = (metrics["dex_files"]["ratio"] == 1
                and min(metrics["methods"]["left"], metrics["methods"]["right"]) >= 12
                and x.get("tech") == y.get("tech") == "Android / 其他")
    identical = x["sha256"] == y["sha256"]
    known = bool(x["package"] and y["package"])
    same_id = known and x["package"] == y["package"]
    certs_known = bool(x["certs"] and y["certs"])
    same_cert = certs_known and x["certs"] == y["certs"]
    signing = ("相同" if same_cert else "不同") if certs_known else "未确认"
    if (x.get("debug_signer") or y.get("debug_signer")) and certs_known:
        signing += "（含调试证书）"
    split = any(m.get("split") or m.get("requires_splits") for m in (x, y))
    limited = a.incomplete or b.incomplete
    notes = []
    for key in PRIMARY:
        if key in hits:
            m = metrics[key]
            notes.append(f'{m["title"]}共有 {m["common"]:,} 项，重合度 {m["ratio"]:.1%}。')
    # Do not treat absent features as negative evidence. A low finding requires
    # enough observable features on both sides and actual disjoint code and content.
    def distinct(key):
        m = metrics[key]
        return (min(m["left"], m["right"]) >= RULES[key][0]
                and m["ratio"] is not None and m["ratio"] <= .15)

    divergent_code = any(distinct(k) for k in ("package_methods", "dart"))
    divergent_content = any(distinct(k) for k in ("assets", "routes", "texts"))
    conflict = divergent_code or divergent_content
    if identical:
        origin = "文件完全一致"
    elif code and content and not conflict:
        origin = "同源证据强"
    elif code or same_dex or len(content) >= 2:
        origin = "存在同源线索"
    elif divergent_code and divergent_content and not limited:
        origin = "同源证据弱"
    else:
        origin = "同源证据有限"

    if identical:
        level, title = "same", "同一份 APK"
        reason = "两个安装包的 SHA-256 完全一致，无法据此认定存在两个独立应用。"
    elif split:
        level, title = "unknown", "拆分包，证据不足"
        reason = "清单显示需要其他拆分文件。请使用两个完整的独立 APK 再判断。"
    elif not known:
        level, title = "unknown", "包名信息不足"
        reason = "至少一侧未能识别包名，无法判断是否对应不同应用。"
    elif same_id:
        if certs_known and not same_cert:
            level, title = "review", "同包名，签名不同"
            reason = "优先核实分发来源、签名轮换或重新打包情况。只凭当前证书差异不能判断换皮。"
        else:
            level, title = "same", "同包名，优先核对版本"
            reason = ("两个 APK 的包名与已验证证书相同。" if same_cert else "两个 APK 包名相同，签名关系尚未确认。")
            reason += "先检查版本、渠道或设备架构差异，暂不判为独立马甲包。"
    elif code and (len(content) >= 2 or ("bundles" in code and content)) and not conflict and not limited:
        level, title = "high", "高度疑似马甲包"
        reason = "包名不同，代码和内容均有多项重合。请核对核心功能、服务对象及实际上架内容，排除白标产品或授权复用。"
    elif code or same_dex or len(content) >= 2:
        level, title = "review", "存在换皮嫌疑，需复核"
        reason = ("有明显重合，也有关键特征差异。" if conflict else "找到了同源或内容复用的线索。")
        reason += "仍需区分模板、共用业务模块与实际产品重复。"
    elif divergent_code and divergent_content and not limited and not content:
        level, title = "low", "马甲包嫌疑较低"
        reason = "可比较的应用代码与内容特征都存在明显差异。静态结果无法排除远程加载或不同实现提供相同服务。"
    else:
        level, title = "unknown", "证据不足，无法判断"
        reason = "可归属的应用代码或内容线索不足。仅凭相同的签名、依赖、权限或图片，无法判断是否为马甲包。"
    if same_dex:
        notes.append("所有 DEX 文件的内容集合一致，仍可能是共用应用框架。")
    if known and x.get("abis") and y.get("abis") and not set(x["abis"]) & set(y["abis"]):
        notes.append("两侧 CPU 架构无交集，原生库与 Flutter 主代码文件摘要差异不能直接说明源码不同。")
    if limited:
        notes.append("静态提取不完整，查看下方分析限制。")
    return dict(level=level, title=title, reason=reason, origin=origin, signing=signing,
                notes=notes, matched=len(hits), package="相同" if same_id else "不同" if known else "未确认")


def compare(a: Scan, b: Scan):
    metrics = {k: metric(k, a, b) for k in METRICS}
    rows, counts = file_changes(a, b)
    warnings = []
    for msg in dict.fromkeys(a.warnings + b.warnings):
        side = "A 与 B" if msg in a.warnings and msg in b.warnings else ("A" if msg in a.warnings else "B")
        warnings.append(f"{side} · {msg}")
    strings = compare_strings(a.strings, b.strings)
    display = ([string_metric(strings)] if strings is not None else []) + list(metrics.values())
    verdict = judge(a, b, metrics)
    advice = recommendations(a, b, verdict, metrics, strings)
    return dict(schema=2, strings=strings, recommendations=advice, created=datetime.now().astimezone().isoformat(timespec="seconds"),
                apps=[a.meta, b.meta], verdict=verdict, metrics=display,
                warnings=warnings, files=rows, counts=counts, similar=approximate(a, b))

"""Review actions from existing evidence. No rescoring, I/O or raw string values."""

_PRIORITY = {"高": 0, "中": 1, "低": 2}
_LABELS = {
    "package_methods": "应用包名下的方法指令序列", "dart": "Dart 模块路径",
    "bundles": "跨平台主代码文件", "dex_files": "DEX 文件内容",
    "assets": "素材", "texts": "默认文案", "routes": "疑似业务路径",
    "sdks": "框架与 SDK", "methods": "候选方法指令序列", "native": "原生库",
}
_CODE = ("bundles", "package_methods", "dart")
_CONTENT = ("assets", "texts", "routes")


def _item(priority, title, evidence, action, check, targets=("meta",)):
    return dict(priority=priority, title=title, evidence=evidence, action=action, check=check,
                targets=list(targets))


def _common(priority, title, metrics, keys, action, check):
    parts = []
    for key in keys:
        row = metrics[key]
        ratio = row.get("ratio")
        rate = f"（重合度 {ratio:.1%}）" if ratio is not None else ""
        parts.append(f"{_LABELS[key]} {row['common']:,} 项{rate}")
    return _item(priority, title, "A 与 B 共有" + "、".join(parts) + "。", action, check, keys)


def _string_review(strings):
    # Per-side counts are distinct strings matching a format, not verified secrets
    # or observed network traffic. Never read rows, samples or source paths.
    review = (strings or {}).get("review") or []
    if len(review) != 2:
        return None
    parts, targets = [], []
    for kind, label in (("credential", "疑似凭据"), ("cleartext", "HTTP 地址"), ("debug", "本机构建路径")):
        left, right = (side.get(kind, 0) for side in review)
        if left or right:
            targets.append("strings/" + kind)
            parts.append(f"{label} A {left:,} 条、B {right:,} 条")
    if not parts:
        return None
    evidence = "按字符串格式筛出" + "，".join(parts) + "。"
    if any(side.get("credential") for side in review):
        return _item("高", "优先核实疑似凭据", evidence,
                     "限制原文报告的访问，在“全部字符串”中核对来源。若确认是有效的服务端密钥，撤销并改由服务端保管。",
                     "逐项记录误报或处置结果。若已撤销密钥，确认旧密钥失效且新包不含替代密钥。", targets)
    if any(side.get("cleartext") for side in review):
        return _item("中", "核查 HTTP 地址是否用于业务请求", evidence,
                     "在“全部字符串”中区分示例网址和业务地址。用测试日志确认实际请求，将明文业务请求迁移到 HTTPS。",
                     "复测对应操作，确认请求使用 HTTPS，并标记仅出现在文档或依赖中的地址。", targets)
    return _item("低", "检查报告中的本机路径", evidence,
                 "在“全部字符串”中检查路径是否含个人目录。分享前可关闭“列出全部字符串”并重新生成报告。",
                 "检查待分享的 HTML 和 JSON，确认没有需要保护的个人目录信息。", targets)


def _product(metrics, level, code, content):
    """Return a product-level check only when separate application IDs are known."""
    if level == "high" and code and content:
        return _common("高", "确认是否需要保留两个独立应用", metrics, [code[0], content[0]],
                     "在相同地区和账号条件下完成两款应用的核心任务。若用户、服务和结果均重复，评估合并入口并迁移用户数据。",
                     "列出各自独有的用户任务和实测结果，或给出合并后的账号、数据与权益迁移方案。")
    if level == "low":
        pairs = []
        for group in (_CODE[1:], _CONTENT):
            candidates = [k for k in group if metrics.get(k, {}).get("ratio") is not None
                          and not metrics[k].get("thin")]
            if candidates:
                pairs.append(min(candidates, key=lambda k: metrics[k]["ratio"]))
        if pairs:
            return _common("低", "实测两侧功能差异", metrics, pairs,
                         "对照实际服务内容，补测登录后或远程配置开启后的核心任务。",
                         "记录两侧可用功能和操作结果。若体验确有差异，保留验证记录即可。")
    if code == ["dart"]:
        return _common("中", "核对 Dart 路径对应的功能", metrics, code,
                     "抽查共同路径对应的源码和页面，区分公共组件与用户实际使用的业务功能。",
                     "为抽查模块标注复用范围和实际行为，避免只凭目录结构认定功能相同。")
    if code:
        return _common("中", "核对相似代码对应的业务", metrics, code[:2],
                     "对照模块清单和运行结果，区分通用框架、共享业务模块和各自提供的服务。",
                     "能将每个抽查模块对应到实际页面或公共依赖，并说明用户得到的服务是否相同。")
    if len(content) >= 2:
        return _common("中", "验证重复内容是否影响核心体验", metrics, content[:2],
                     "用相同条件分别打开两款应用，核对主要内容、服务对象和完成任务后的结果。",
                     "保存可复现的差异记录。若服务完全重复，评估是否可由同一应用承载。")
    if content:
        return None  # A single hit gets the more specific content action below.
    weak = [k for k in ("sdks", "methods", "native") if metrics.get(k, {}).get("common")]
    if weak:
        return _common("中", "区分第三方依赖与业务代码", metrics, weak[:2],
                     "用两侧依赖清单标注公共 SDK 和框架，再对照核心业务模块与功能记录。",
                     "列出共同项的来源。若仅能归因于通用库，保留证据不足的结论。")
    comparable = sum(metrics.get(k, {}).get("ratio") is not None for k in _CODE + _CONTENT)
    return _item("中", "补充核心功能的实测证据",
                 f"A 与 B 有 {comparable} 类主要特征可比较，均未达到重合条件。" if comparable
                 else "A 与 B 缺少两侧都能提取的主要代码和内容特征。",
                 "取得同一发布阶段的完整安装包，在相同地区和账号条件下分别完成核心任务。",
                 "记录版本、操作步骤与结果。尚未覆盖的功能单独标为待验证。")


def recommendations(a, b, verdict, metrics, strings) -> list[dict]:
    """Return one to six actionable checks, ordered by urgency then relevance."""
    x, y = a.meta, b.meta

    def sides(predicate):
        return " 与 ".join(label for label, meta in (("A", x), ("B", y)) if predicate(meta))

    items = []
    identical = bool(x.get("sha256") and x["sha256"] == y.get("sha256"))
    split = sides(lambda m: m.get("split") or m.get("requires_splits"))
    unknown = sides(lambda m: not m.get("package"))
    same_id = not unknown and x["package"] == y["package"]
    limited = " 与 ".join(n for n, app in (("A", a), ("B", b)) if getattr(app, "incomplete", False))
    cert_conflict = same_id and x.get("certs") and y.get("certs") and set(x["certs"]) != set(y["certs"])
    disjoint = x.get("abis") and y.get("abis") and set(x["abis"]).isdisjoint(y["abis"])

    if identical:
        items.append(_item("高", "确认是否重复选择了同一份 APK", "A 与 B 的文件 SHA-256 完全一致。",
                           "如果要对比两次构建，从对应的发布记录重新选取安装包。",
                           "核对两个文件摘要与预期产物。若目的只是验证文件一致性，当前结果已满足要求。"))
    elif split:
        items.append(_item("高", "换用完整的独立 APK", f"{split} 的清单含拆分安装标记。",
                           "从同一版本的构建产物中选取可独立安装的 APK，避免单独比较基础包或配置包。",
                           "重跑后两侧均无拆分提示，目标功能的代码和资源均已纳入比较。"))
    elif unknown:
        items.append(_item("高", "先核实安装包身份", f"{unknown} 未能识别包名。",
                           "检查 AndroidManifest.xml 是否完整，并从构建记录取得对应版本的原始 APK。",
                           "重跑后 A 与 B 均能显示包名，并与各自构建记录一致。"))
    elif cert_conflict:
        items.append(_item("高", "核对同包名应用的签名差异", "A 与 B 包名相同，已验证的签名证书集合不同。",
                           "按渠道核对应用签名证书和密钥轮换记录，确认是否混入测试包或重新签名的版本。",
                           "每个指纹都能对应渠道记录。若属于同一更新链，用可信构建验证升级与数据保留。"))
    elif same_id:
        items.append(_item("中", "先核对同包名的构建版本", "A 与 B 的包名相同，安装包文件摘要不同。"
                           if x.get("sha256") and y.get("sha256") else "A 与 B 的包名相同。",
                           "对照版本号、渠道、构建模式与发布记录，在文件差异中检查意外新增或缺失的模块。",
                           "逐项解释关键文件变化，确认目标版本的功能和升级流程符合预期。", ["meta", "diff"]))

    if not (identical or split or unknown):
        if limited:
            items.append(_item("高", "补全受限的静态分析", f"{limited} 的部分代码或关键特征未能完整提取。",
                               "按分析限制定位跳过的模块。核对原始构建产物，必要时用对应源码和测试记录补证。",
                               "复测时相应限制已解除，或明确记录仍未覆盖的模块和结论边界。", ["method"]))
        elif not same_id:
            code = [k for k in _CODE if metrics.get(k, {}).get("matched")]
            content = [k for k in _CONTENT if metrics.get(k, {}).get("matched")]
            # A review triggered by content alone must not turn identical
            # Flutter/React Native DEX shells into app-code evidence.
            if (not code and len(content) < 2 and verdict.get("level") == "review"
                    and metrics.get("dex_files", {}).get("ratio") == 1):
                code.append("dex_files")
            primary = _product(metrics, verdict.get("level"), code, content)
            if primary:
                items.append(primary)
            reused = [key for key in ("assets", "texts") if key in content]
            if reused:
                labels = "和".join(_LABELS[key] for key in reused)
                items.append(_common("中", f"核实共用{labels}的用途", metrics, reused,
                                   "在两侧页面抽查共同项，区分公共模板和核心内容，修正过期文案或误用的品牌素材。",
                                   "记录抽查项的来源、使用授权和展示位置，复测页面与实际服务一致。"))
            if "routes" in content:
                items.append(_common("中", "确认共同路径的实际用途", metrics, ["routes"],
                                   "对照接口文档和授权测试日志，区分本地路径、公共服务和实际业务请求。",
                                   "为抽查项记录服务用途，并确认测试账号只能访问预期数据。"))

        perms = metrics.get("permissions", {})
        left = perms.get("left", 0) - perms.get("common", 0)
        right = perms.get("right", 0) - perms.get("common", 0)
        if left > 0 or right > 0:
            items.append(_item("中", "核查两侧独有权限", f"仅 A 声明 {left:,} 项权限，仅 B 声明 {right:,} 项权限。",
                               "在权限声明中逐项核对功能用途和依赖来源。移除确认无用的权限，并回归测试相关流程。",
                               "保留的权限均有对应功能。对运行时权限，验证拒绝授权后仍可使用无关功能。", ["permissions"]))

    if not identical and not cert_conflict:
        debug = sides(lambda m: m.get("debug_signer"))
        unverified = sides(lambda m: "certs" in m and not m["certs"])
        if debug or unverified:
            evidence = (f"{debug} 的证书含调试标记。" if debug else "")
            evidence += f"{unverified} 未能验证签名。" if unverified else ""
            items.append(_item("中", "确认发布包的签名来源", evidence,
                               "如需评估正式版本，选取对应渠道的发布包，在装有 Java 和 Android Build Tools 的环境中复验。",
                               "两侧证书指纹分别与各自渠道的发布记录相符。"))
    if disjoint and not (identical or split or unknown):
        items.append(_item("中", "用相同 CPU 架构复测", "A 与 B 支持的 CPU 架构没有交集。",
                           "若有对应构建，选取相同架构、相同构建模式的 APK 再比较原生库和主代码文件。",
                           "确认两侧架构一致，或把架构导致的二进制差异列为不可直接比较。"))

    review = _string_review(strings)
    # Reserve room for a concrete report-handling issue regardless of how many
    # other technical differences exist. Sorting is stable within each priority.
    if review:
        items = items[:5] + [review]
    return sorted(items, key=lambda item: _PRIORITY[item["priority"]])[:6]

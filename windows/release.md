本地对比两个 Android APK，生成包含字符串明细、文件差异和整改建议的中文 HTML 报告，支持另存 JSON。两个桌面版都包含测试用的示例 APK 和分析引擎，无须单独安装 Python。

| 系统 | 下载文件 | 使用方法 |
| --- | --- | --- |
| Windows 10 / 11，x64 | `APK-Compare-Windows-x64.zip` | 完整解压后运行 `APKCompare.exe`。完成后用默认浏览器查看报告。 |
| macOS 13 及以上，Apple 芯片 | `APK-Compare-macOS-arm64.zip` | 解压后将 `APK 对比.app` 拖到「应用程序」并打开。 |

先点「载入示例」即可体验。分析真实文件时，建议使用完整独立的 APK。签名验证需要另装 Android SDK Build Tools 和 Java，缺少时报告会标出限制。

报告默认含字符串原文，分享前请检查敏感信息。静态分析结果仅供复核。Windows 版未进行代码签名，Mac 版使用本地签名，未经 Apple 公证。

# LinkPulse iOS / Android 移动端 GPLv3 分发合规前置审查（P5 阻断门禁）

> **审查状态**：`PRE_DISTRIBUTION_REVIEW_REQUIRED`（本文件为工程与法务前置审查清单；**在未就目标分发渠道取得明确合规结论与签字放行前，禁止向任何公开商店或外部渠道发布二进制包**）。
> **涉及上游许可**：`LinkPulse` 主仓（`GPL-3.0-or-later`）、`third_party/moonlight-common-c`（`GPL-3.0-or-later`）、`linkpulse-engine-{win,mac}`（`GPL-3.0-only`）、Windows 随包 `FFmpeg 7.1.1`（`GPL-3.0`）。

---

## 1. 核心法律与技术事实（严禁幻想绕过）

1. **FFI 边界不能规避 GPLv3 传染/对应源码义务**：将 `moonlight-common-c` 或 `linkpulse-core` 静态/动态链接进 `linkpulse-ffi`（`staticlib` / `cdylib`），再由 SwiftUI（iOS）或 Kotlin Compose（Android）调用，形成的整个可执行 App 在 GPLv3 下构成单一组合作品（Combined Work），**不得宣称套一层 C-ABI/UniFFI/JNI 即可豁免 GPLv3 义务**。
2. **Apple App Store 条款与 GPLv3 §6 / §7 的已知冲突**：
   - GPLv3 第 6 条与第 7 条禁止分发者在 GPLv3 之外附加“进一步限制”（further restrictions），且第 6 条要求允许接收者自由再分发及在用户设备上运行修改后的版本（反 Tivoization / DRM 限制）；
   - Apple App Store 标准分发协议对最终用户施加了 FairPlay DRM、设备绑定、禁止自由再分发与仅限 App Store 协议范围的使用限制，**FSF 长期认定标准 Apple App Store 条款与 GPLv3 存在直接不兼容**（典型案例：VLC 曾因 GPLv2/v3 冲突从 App Store 下架，直至完成全部版权人重新许可为 MPLv2/LGPL）。
3. **全平台对应源码义务**：不仅限于 iOS/Android，Windows 与 macOS 分发的全部一体包（含外部 `linkpulse-engine-{win,mac}` 与 `FFmpeg 7.1.1`）均须严格满足 GPLv3 §6(b)/(d) 的对应源码（Corresponding Source）可获取性与随包 `LICENSE` + `THIRD_PARTY_NOTICES.md` 完整性。

---

## 2. 候选分发渠道逐项审定矩阵（全部为待审候选，无自动豁免）

> **强制原则**：以下所有渠道（包括 App Store、TestFlight、AltStore/侧载、Apple 企业分发、Google Play、GitHub Releases APK 等）均列为**待逐项审定的候选渠道**。**没有任何渠道因技术形态（如侧载或企业签名）就自动等同于 GPLv3 合规**——均须逐项核验协议附加条款、源码交付、第三方依赖许可证与版权人授权。

| 候选渠道 | 平台 | 已知冲突点 / 核查风险 | 合规放行前必须满足的前置条件 | 当前结论 |
| :--- | :---: | :--- | :--- | :---: |
| **Apple App Store** | iOS | FairPlay DRM + Apple Media Services 条款禁止再分发，直接与 GPLv3 §6/§7 冲突 | 方案 1：仅分发自研/已取得全部版权人书面双许可（如 Apache-2.0/MIT/MPL-2.0）且移除未获双许可 GPLv3 代码（含 `moonlight-common-c` 替换或取得其全部贡献者商业/宽松许可）；方案 2：取得专职知识产权律师针对特定分发形态的书面合规意见 | **禁止发布（待审定）** |
| **TestFlight** | iOS | 同样受 Apple Developer Program 与 TestFlight 条款约束（含测试人员上限、到期失效与禁止再分发） | 须完成法务核查确认内部测试 vs 外部公开 TestFlight 是否触发 GPLv3 “Convey” 与附加限制冲突 | **禁止对外分发（待审定）** |
| **AltStore / 用户自行编译与侧载（IPA）** | iOS | 虽可避免 App Store DRM，但若由项目方直接打包分发预编译 IPA，仍须完整履行 GPLv3 §6 对应源码交付、签名重签说明与全部传递依赖许可核查；用户本地从源码自编译不涉及第三方分发 | ① 明确区分“仅发布源码供用户本地 Xcode 自编译”与“分发预编译 IPA”；② 若分发 IPA，须随附精确版本对应源码包、完整 `THIRD_PARTY_NOTICES.md`、可复现构建说明与不含闭源限制条款的分发声明 | **待逐项审定** |
| **Apple Enterprise / Ad-Hoc 分发** | iOS | Apple Enterprise 协议禁止向组织外分发，且企业签名附带内部使用限制条款 | 仅限审定企业内部自用（不构成向外部第三方 Convey）的边界，严禁借企业证书对外公众分发 | **待逐项审定** |
| **Google Play / GitHub Releases APK** | Android | Android APK 不含强制 FairPlay DRM，但 Google Play 分发条款及任何闭源 SDK（如 Google Play Services 专有组件）均须核查 GPLv3 兼容性 | ① 纯 FOSS 依赖审计（禁止混入 GPL 不兼容闭源统计/广告/推送 SDK）；② 同步发布精确 tag 对应源码、可复现构建脚本与包内 `LICENSE`/`THIRD_PARTY_NOTICES.md` | **待逐项审定** |

---

## 3. P5 阶段开发与验收的诚实分级口径

1. **Wave 3 工程成果（本 Windows 主机可完成与验证）**：
   - `crates/linkpulse-ffi` 真实 Rust 控制器、冻结 C-ABI 头文件 `crates/linkpulse-ffi/include/linkpulse_ffi.h`、完整内存所有权管理与 `cargo test --locked -p linkpulse-ffi` 全绿；
   - `apps/ios`（SwiftUI + VideoToolbox + Metal + `UIDocumentPicker` + 本地网络权限声明）与 `apps/android`（Kotlin Compose + MediaCodec + `SurfaceView` + Oboe + SAF + JNI 桥）源码工程结构与 FFI 契约 100% 对齐。
2. **P5 最终发布硬门禁（不得省略或虚报）**：
   - **合规门禁**：目标渠道完成第 2 节法务/许可证书面审定；
   - **原生构建门禁**：在 macOS Runner 执行 `xcodebuild -scheme LinkPulse -destination generic/platform=iOS build CODE_SIGNING_ALLOWED=NO`，在 Android SDK 环境执行 `.\gradlew.bat assembleDebug testDebugUnitTest`；
   - **真机实测门禁**：iOS / Android 真机完成硬解渲染、低延迟多点触控、系统文件选择互通、前后台切换与 Wi-Fi/5G 切网恢复实测留证。

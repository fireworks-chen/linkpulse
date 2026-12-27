# LinkPulse Android Client (P5 · Pure Controller)

> **角色声明**：Android 端严格为 **纯主控端（Controller Only，`support_level: controller_only_fallback`）**，不实现任何被控宿主、不开启 `:48191` 被控服务、不包含 Windows SudoVDA 或任何被控捕获代码。

---

## 1. GPLv3 分发合规前置审查与纯 FOSS 依赖守则

在向任何公开商店（Google Play）或外部渠道分发预编译 APK/AAB 之前，**必须完整履行 [`docs/compliance/ios_gplv3_review.md`](../../docs/compliance/ios_gplv3_review.md) 中的合规门禁与书面审定**（包括对应源码包、完整 `LICENSE` 与 `THIRD_PARTY_NOTICES.md` 及分发条款核查）。

本项目 Gradle 配置严格执行 **纯 FOSS 依赖守则**：
- **仅允许**：AndroidX / Jetpack Compose / Material3（Apache-2.0）、Kotlin Coroutines / Serialization（Apache-2.0）、Google Oboe（Apache-2.0，经 Gradle Prefab 链接）、JUnit 4（EPL-1.0）以及本项目 Rust FFI 内核 `crates/linkpulse-ffi`。
- **严禁引入**：Google Play Services 专有组件、Firebase、Crashlytics、闭源统计/广告/推送 SDK。
- **最小权限原则** (`AndroidManifest.xml`)：仅声明 `INTERNET`、`ACCESS_NETWORK_STATE`、`CHANGE_WIFI_MULTICAST_STATE`、`FOREGROUND_SERVICE`、`FOREGROUND_SERVICE_MEDIA_PLAYBACK`；严禁声明麦克风、相机、精确定位或传统外部存储权限，文件上传完全通过系统 Android Storage Access Framework (`ActivityResultContracts.OpenDocument`) 完成。

---

## 2. 工程架构与冻结 C-ABI 对齐

| 层级 | 目录 / 文件 | 职责 |
| :--- | :--- | :--- |
| **Gradle & 清单** | `settings.gradle.kts`, `build.gradle.kts`, `gradle.properties`, `app/build.gradle.kts`, `app/src/main/AndroidManifest.xml` | Jetpack Compose + Material3 + NDK CMake + Prefab Oboe + JUnit 单测配置 |
| **Native JNI / Oboe** | `app/src/main/cpp/CMakeLists.txt`, `linkpulse_jni.c`, `oboe_audio_engine.cpp` | 精确绑定 `crates/linkpulse-ffi/include/linkpulse_ffi.h` 全部 21 个 `lp_ffi_*` 函数（含 `lp_ffi_free_string` 零泄漏释放、安全 `AttachCurrentThread`/`DeleteLocalRef`、零拷贝 `NewDirectByteBuffer` 热路径视频/音频回调）与 Oboe 低延迟音频引擎 |
| **FFI 桥与模型** | `ffi/LinkPulseNative.kt`, `model/LinkPulseModels.kt` | 线程安全句柄锁、ABI 版本校验、事件序号去重、SPKI 64-hex 强制校验、能力门控与坐标映射 |
| **局域网发现** | `discovery/NsdDiscoveryService.kt` | Android `NsdManager` 仅浏览 `_linkpulse._udp.` 并解析 v2 TXT 记录（自动过滤 `role=controller`） |
| **硬解、音频与恢复** | `streaming/MediaCodecSurfaceDecoder.kt`, `streaming/OboeAudioPlayer.kt`, `streaming/NetworkLifecycleMonitor.kt`, `streaming/SessionForegroundService.kt` | H.264/HEVC/AV1 `MediaCodec` (`KEY_LOW_LATENCY`) 零拷贝直出 `SurfaceView` 与切前后台 Surface 重建；Opus -> Oboe 低延迟输出与设备热切换恢复；`ConnectivityManager.NetworkCallback` Wi-Fi/5G 切网恢复（严格保持 SPKI 固定） |
| **SAF 文件与 Compose UI** | `tools/SafFileTransferBridge.kt`, `ui/**`, `MainActivity.kt` | `OpenDocument` 安全缓存拷贝并调用 `enqueueTransfer`；设备列表、详情、QR/6 位码强制 SPKI 配对、全屏多点触控 `SurfaceView` + 悬浮工具条（仅看/静音/键盘/文件/终端/断开）、轻量终端与传输队列页 |
| **单元测试** | `app/src/test/java/dev/linkpulse/android/LinkPulseContractTest.kt` | 坐标归一化、事件序号去重与旧 `attempt_id` 拒绝、SPKI 校验与 QR URI 解析、能力门控、NSD TXT 解码与 JNI 生命周期契约单测 |

---

## 3. Android SDK 构建与验收命令

在安装了 Android SDK（API 35）、Android NDK（r26+ / CMake 3.22.1）、Gradle Wrapper 以及 Rust Android 交叉编译工具链的环境中执行：

1. **交叉编译 Rust FFI 动态库**（产出 `app/src/main/jniLibs/<abi>/liblinkpulse_ffi.so`）：
   ```bash
   ./scripts/build_rust_android.sh
   ```
2. **构建 Debug APK 并运行 JUnit 单元测试**（Windows PowerShell / CMD）：
   ```powershell
   .\gradlew.bat assembleDebug testDebugUnitTest
   ```

---

## 4. 本机构建与验证状态诚实声明

- **未在当前 Windows 主机执行原生 Android 编译与单测**：当前 Windows 构建机未安装 Android SDK、Android NDK 或 Gradle，因此**尚未执行** `.\gradlew.bat assembleDebug testDebugUnitTest` 及真机实测；上述验收门禁仍为 P5 最终发布的硬前置条件（见 `docs/compliance/ios_gplv3_review.md` 第 3 节）。
- **本机已完成的可重复静态与 C-ABI 核验**：
  1. 逐一核对 `crates/linkpulse-ffi/include/linkpulse_ffi.h` 冻结头文件全部 21 个 `lp_ffi_*` 函数声明与 `linkpulse_jni.c`、`LinkPulseNative.kt` 的 JNI 符号及参数类型 100% 匹配；
  2. 使用本机 MinGW `gcc -fsyntax-only -std=c11 -Wall -Wextra -Werror` 结合 `crates/linkpulse-ffi/include/linkpulse_ffi.h` 与 JDK `jni.h` 对 `linkpulse_jni.c` 完成零警告语法/类型核验；
  3. 静态审计确认 `apps/android/` 内零闭源统计/广告/Play Services 依赖，零 Windows SudoVDA 或被控宿主逻辑。

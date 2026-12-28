# sb-easy 共享工作台

Android、iOS、Linux 桌面、macOS、Windows 本地界面、Agent 控制台和管理面板共用[同一份 NSH 页面代码](../nsh-ui/WorkspaceApp.tsx)。窄屏在底部切换栏目，标签较多时可横向滑动。宽度达到 780 时改用左侧导航，达到 1050 时并排展示内容分区。宽度均按 NSH 的逻辑像素计算。

首页把连接状态、主按钮和统计放在一起。山景和图标由 NSH 在本地绘制，线路图案只作装饰。实际状态和操作由各端提供。节点列表用勾选和文字标记当前节点，支持按名称或分组搜索、按延迟排序。手机上键盘弹出后，如果空间不足，搜索时会暂时收起上方操作区和底部栏目，给搜索结果留出位置。清空搜索保留已选分组，同页刷新保留筛选和排序，切换页面后重置。

各端展示自己能执行的操作。例如，手机上点「启动 VPN」会进入系统授权流程，Linux 可以在连接前选择是否启用 TUN。管理面板的栏目随账号权限变化。tvOS 当前使用同一份 Apple 页面模型和操作表，由 SwiftUI 处理遥控器焦点和返回键。固定的 NSH 0.11.0 SDK 没有 tvOS 版本。

## 入口与兼容

| 平台 | 共享页面与操作 | 原生能力及完整界面入口 |
|---|---|---|
| [Android](../android/README.md#nsh-主界面与兼容包) | 总览、连接、服务分组与节点、健康检测、订阅管理、流量明细、规则与日志摘要、诊断和设置 | 注册、权限、VPN、敏感输入、完整配置、复杂编辑、采集、更新及备份由原生界面处理。在设置切换 NSH 和 Compose |
| [iOS、macOS、tvOS](../apple/README.md#shared-nsh-workspace) | 总览、配置、节点、订阅、路由、流量、诊断、日志与设置 | iOS 内嵌 SDK，macOS 在 WKWebView 运行离线资源，tvOS 用 SwiftUI。网络扩展、钥匙串、系统授权、冲突对比和编辑器留在 Apple 端 |
| [Linux 桌面](../linux/README.md#共享工作台) | 连接、模式、策略组、节点、测速、订阅、路由、流量、诊断、配置和更新 | 普通用户窗口在 WebKitGTK 中加载内置资源。GTK 处理输入、确认和完整记录。窗口顶部可切换。系统钥匙串、D-Bus 和 Polkit 沿用现有实现 |
| [Windows](../windows/README.md#shared-workspace) | 总览、连接、代理、订阅、路由、流量、诊断和设置 | 浏览器从原有本地服务加载资源。服务继续控制网络、身份和代理。插件、凭据、同步和详细编辑可回到经典界面 |
| [Agent](../agent-ui/README.md) | 总览、代理、路由测试、诊断、配置同步和设备设置 | 沿用 Svelte 的认证、草稿和提交逻辑。敏感输入和完整运行配置留在原页面 |
| 管理面板 | 登录后的全部 13 个路由，包含设备、节点、订阅、配置、告警、账号和下载 | 登录、复杂表单、完整详情和敏感操作沿用 Vue。通过「更多」访问有权限的其他栏目和偏好设置。支持 Ctrl K 和 ⌘ K |

三套 Web 界面提供「经典界面」与「工作台」入口。在地址后加 `?classic=1` 可以直接进入经典界面。缺少资源、版本不匹配或启动失败时可以继续使用原来的界面。旧版列表组件仍可在经典界面中使用。

本次只改界面与打包方式，无需迁移数据库、重新注册设备或重新导入订阅。切换界面不应主动发起连接或断开已有连接。切换设备模式、切换配置、应用网络设置等原有操作仍可能改变连接。

## 数据和操作如何共享

1. 宿主读取现有状态，生成[页面数据](../nsh-ui/workspace.ts)。例如仅展示节点名、分组和延迟。原始订阅、口令、设备令牌、完整日志和配置不作为页面数据传入。
2. NSH 发送 `ready`，标明支持的协议版本。状态通过 `snapshot` 更新。共享组件没有通用的网络、文件、进程或设备操作权限。
3. 点击时仅回传 `select` 和选项编号。各端只接受当前页面允许的操作，沿用原有业务检查和确认步骤。三套 Web 界面还共用[桥接代码](../shared/web/workspace.ts)。新增操作时同时覆盖禁用、切页、刷新和权限变化。
4. Android、Apple 和 Linux 分别在 [Workspace.kt](../android/app/src/nsh/java/io/sbeasy/android/Workspace.kt)、[WorkspaceModel.swift](../apple/App/WorkspaceModel.swift) 和 [workspace.c](../linux/src/workspace.c) 中构建页面。后端、代理核心、VPN 扩展和 TUN 服务无需加载 NSH。

## 字体

工作台使用 [Vibe42 Sans 1.105](https://fonts.vibe42.ai/en/) 的原版可变字体，包含英文字母和数字。中文和其他未覆盖的字符由系统字体显示。字体、[OFL](../nsh-ui/fonts/OFL.txt) 和[保留名称说明](../nsh-ui/fonts/RESERVED-FONT-NAMES.txt) 随界面离线打包。系统授权弹窗及兼容界面可沿用平台字体。无需访问字体站点或安装系统字体。

## 本地复验

以下命令从仓库根目录运行。SDK 固定为 0.11.0，生成文件不纳入 Git。更改共享界面后重新生成目标平台资源。首次构建需要下载编译器和对应 SDK。各平台其他依赖见上表。

```sh
python3 scripts/build-nsh.py android web ios test
bash android/gradlew -p android :core:testDebugUnitTest :libbox-bridge:testDebugUnitTest :app:testDebugUnitTest :app:lintDebug :app:assembleDebug
python3 apple/Tests/check_workspace_fonts.py
for project in frontend agent-ui windows/ui; do
  (cd "$project" && npm ci && npm run build)
done
(cd frontend && node --experimental-strip-types --test tests/*.test.mjs)
(cd agent-ui && npm run check && node --experimental-strip-types --test tests/*.test.mjs)
(cd windows/ui && npm test)
node scripts/test-nsh-workspace.cjs
node scripts/check-desktop-ui.cjs
linux/scripts/build.sh
ctest --test-dir build/linux-desktop -R '^linux_' --output-on-failure
```

浏览器脚本需要可导入的 Playwright 和 Chromium。可通过 `NODE_PATH` 指向 Playwright 所在的 node_modules，通过 `CHROMIUM` 指定浏览器程序。脚本拦截网络请求，使用模拟数据。独立测试生成的截图在 `build/nsh/screens/`。可对照 `home-light.png`、`home-dark.png`、`routing.png`、`narrow-en.png` 和 `desktop-wide.png` 检查明暗主题、节点选择、英文窄屏和双栏布局。Linux 测试用私有 D-Bus、Xvfb、临时目录和回环代理，覆盖正常连接、界面更新失败后的 GTK 接管和断开。

Android 7 和 32 位 x86 使用 `-PsbNsh=false`。模拟器触屏用例位于 [NshNodePickerTest.kt](../android/app/src/nshAndroidTest/java/io/sbeasy/android/NshNodePickerTest.kt)。Apple 构建使用 `xcodegen generate --spec apple/project-nsh.yml`，兼容工程为 `apple/project.yml`。Linux 只构建 GTK 可给 CMake 传 `-DSBL_NSH=OFF`。

## 本地验证记录

2026-12-28 使用本地构建、合成配置及隔离测试环境复核。未发布安装包或更新线上服务。

| 范围 | 结果 | 验证内容 |
|---|---|---|
| NSH 共享组件 | 7 项通过，Chromium 离线脚本通过 | 宽窄屏、深色模式、键盘弹出时的可见区域、搜索 2,000 项中的末项、同页刷新、禁用操作、字体注册 |
| Android | 默认构建 222 项 JVM 测试通过，兼容版 4 项应用测试通过 | 默认构建覆盖 core 184 项、libbox-bridge 27 项、app 11 项。Lint 剩余 30 项警告，0 错误 |
| Android 13 x86_64 模拟器 | 4 项触屏测试通过 | 含 512 项列表和缺少握手的回退场景。另手动验证导入、默认节点切换、两种界面往返和中英混排。最后两处 Kotlin 扩展方法替换后重跑了构建、JVM 和 Lint |
| 管理面板、Agent、Windows UI | 分别 30、6、87 项单测通过，三套构建通过 | 浏览器验证角色权限、切换节点、订阅刷新、草稿、搜索快捷键和回退。使用临时 SQLite 和 C 服务额外验证静态资源，业务接口为模拟数据 |
| Windows 本地资源服务 | MinGW 编译及 Wine 测试通过 | 校验打包字体可读取、内容类型正确，未放宽插件来源访问限制 |
| Linux 桌面 | 11 项通过，独立 GTK 兼容构建的界面测试通过 | 真实内嵌核心与回环代理收发请求，模拟更新失败后通过 GTK 断开。高权限 TUN 服务没有链接 WebKit |
| Apple | Swift 7 项和 C 1 项通过 | 在 Linux 上验证页面与操作、三个目标语法、字体资源。Chromium 离线加载 12 个 Apple 页面，未运行 Xcode |

发布前仍需分别核验实体 Android 设备的 VPN 授权、后台恢复和受管同步，Windows 原生服务与系统代理，Apple 的 Xcode 构建、Network Extension、遥控器及设备权限，以及 Linux 目标桌面的 TUN 授权和休眠恢复。浏览器模拟请求、模拟器和本地回环代理不能证明生产网络连通性。

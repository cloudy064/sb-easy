# sb-easy 跨端重构与性能对比

当前默认界面和验证步骤见[共享工作台](nsh-workspace.md)。下文保留旧版列表的历史数据。

2026-12-26 在 Linux x86-64 上以 `47c2742` 为旧版，与本次工作区的构建交错测试。使用合成数据和本地服务，不读取真实设备、订阅或流量。各表里的时间越短越好。结果只说明列出的操作，不能推算代理网速、电池续航或所有页面的启动速度。

## 当时的列表改动

[Native Shell 0.11.0](https://github.com/longbridge/nsh/releases/tag/v0.11.0) 的同一份 [TSX 界面](../nsh-ui/App.tsx) 负责查找、分组、按延迟排序和按需显示行。各端传入展示字段和条目标识。点选后，宿主按当前列表重新校验标识，并继续使用各端的权限、编辑和提交流程。共享组件不接收登录令牌、订阅链接和完整节点配置。可参阅[官方嵌入说明](https://nsh.dev/zh-CN/docs/embedding/)。

| 端 | 已接入的操作 | 兼容方式 |
|---|---|---|
| Web 管理台 | 设备、设备域名、节点、订阅、配置 | 点击「NSH 紧凑视图」切换，按账户记住偏好 |
| Agent 本地控制台 | 代理策略中的节点选择 | 浏览器记住偏好 |
| Windows 本地 Web | 服务分流、节点与订阅的查找和详情 | 当前标签页记住偏好 |
| Android | 节点选择、从多个订阅中搜索并进入编辑器 | NSH 构建支持 Android 8 及以上，可切回原生列表 |
| iOS | 已连接时切换节点、断开时查找和切换配置 | 独立 XcodeGen 配置，可切回 SwiftUI |
| Linux、macOS、tvOS | Linux 优化同步状态检查，各端复用优化后的导入核心 | 保持 GTK 或 SwiftUI |

登录、系统授权、VPN 隧道、完整编辑器、插件、诊断等仍由原有实现负责。三套 Web 初次访问使用标准界面。开启紧凑视图才加载本地 NSH 资源，加载失败时返回标准界面。

## 查找同一条记录

Chromium 159，1280 × 850，使用生产构建。测试从触发一次输入到显示唯一匹配项并计算完页面布局，目标是数据集的最后一项。每种模式各开 3 个新页面，每页预热 1 次，正式测 7 次，取 21 次的中位数。清空搜索和首次启动另计。

| 数据规模 | 旧版 | 新标准列表 | NSH | NSH 较旧版耗时减少 |
|---|---:|---:|---:|---:|
| 300 台设备 | 7.0 ms | 1.9 ms | 1.9 ms | 72.9% |
| 1,000 条域名 | 10.0 ms | 1.0 ms | 2.0 ms | 80.0% |
| 5,000 个节点 | 3.5 ms | 1.5 ms | 2.6 ms | 25.7% |

设备查找两种新模式持平。标准列表查找域名和节点更快。NSH 在长列表上的优势是同时保留的页面元素更少。例如域名页初始元素总数从 11,208 降到标准模式 744、NSH 模式 402。元素数包含页面外壳和嵌入框，不能直接换算为内存用量。

| 标准模式的额外测试 | 旧版 | 新版 | 耗时减少 |
|---|---:|---:|---:|
| 设备连续筛选 4 次 | 115.25 ms | 19.70 ms | 82.9% |
| 域名连续筛选 4 次 | 158.40 ms | 11.90 ms | 92.5% |
| 节点连续筛选 4 次 | 27.30 ms | 22.05 ms | 19.2% |
| 回填 2,000 个模拟测速结果 | 250.14 ms | 7.22 ms | 97.1% |

连续筛选取 12 组中位数。回填只测 Pinia 数据更新，预热 2 轮后取 5 轮中位数。把按编号逐项查找改为复用索引，实际测速和网络等待时间未计入。

## 启动与安装代价

| 进入页面首次请求的资源 | 旧版 | 新版 | 变化 |
|---|---:|---:|---:|
| 管理台设备页 JS 和 CSS，逐文件 gzip | 109,296 B | 96,310 B | −11.9% |
| 管理台域名页 JS 和 CSS，逐文件 gzip | 117,651 B | 103,718 B | −11.8% |
| 管理台节点页 JS 和 CSS，逐文件 gzip | 92,703 B | 95,596 B | +3.1% |
| Agent 概览 JS 原始大小 | 98,786 B | 68,978 B | −30.2% |
| Windows 概览 JS 原始大小 | 293,636 B | 217,688 B | −25.9% |

- 三端首次启用 NSH 都会额外请求约 1.98 MB（1,984,910 B）。该值为实际请求文件的大小之和，含预压缩的 WebAssembly，未计 HTTP 头。旧浏览器缺少流式解压能力时会请求原始模块，合计约 5.05 MB。保留两份模块也会增加打包体积。
- 使用本机 C 静态服务，首次点开紧凑视图到显示搜索框和行数，3 个新页面中位数分别为设备 165.3 ms、域名 166.5 ms、节点 207.3 ms。公网访问还会受带宽和延迟影响。
- 在同一版源码中比较启用和关闭 NSH 的 ARM64 调试 APK，42.36 MiB → 66.35 MiB，增加 23.99 MiB（56.6%）。x86_64 为 44.58 MiB → 70.72 MiB。三架构通用调试包共 172.71 MiB。普通构建仍支持 Android 7 和 32 位 x86。

## 服务端和客户端内核

| 单次操作 | 旧版 | 新版 | 耗时减少 |
|---|---:|---:|---:|
| C 服务生成 4,096 个节点的出站配置 | 4.557 ms | 2.893 ms | 36.5% |
| C 服务解析 4,096 个 JSON 节点 | 4.651 ms | 3.389 ms | 27.1% |
| Agent 按 256 个域名汇总 8,192 条活动连接 | 14.635 ms | 6.083 ms | 58.4% |
| Lite 为含 4,096 个节点的配置生成直连模式 | 2.099 ms | 0.726 ms | 65.4% |
| Windows 更新 1,024 条活动连接统计 | 10.316 ms | 0.760 ms | 92.6% |
| Linux 检查 1,024 个节点是否待同步 | 1.414 ms | 0.041 ms | 97.1% |
| Android JVM 导入 512 个不同名称节点 | 4.849 ms | 2.094 ms | 56.8% |
| Android JVM 导入 512 个同名节点 | 8.718 ms | 2.023 ms | 76.8% |
| Apple C 核心导入 256 个不同名称节点 | 1.362 ms | 1.142 ms | 16.2% |
| Apple C 核心导入 256 个同名节点 | 12.393 ms | 1.116 ms | 91.0% |

C 服务和 Agent 复用按标签或连接 ID 的索引，减少对象复制。Lite 直连依旧校验所有节点，跳过随即会被丢弃的副本。移动端缓存重名编号，减少反复尝试。以上收益来自各层的数据处理改造。

C 基准用 GCC 16.1.1 和 `-O3`，固定 CPU 12，统计进程 CPU 时间。每轮预热 2 次后取 15 次中位数。按旧新、新旧、旧新交错测 3 轮，取三轮中位数。连接统计测已建立的连接。移动端同样交错三轮，Android JVM 预热 50 次，Apple C 预热 15 次，每轮各测 31 组，每组连续导入 3 次并取平均值，再比较中位数。移动端导入用 Linux 主机运行，Windows 用 MinGW 和 Wine。详见[桌面端测量方法](desktop-performance.md)。

## 构建与复测

从仓库根目录运行。建议使用 Python 3.13、Node.js 24 和支持当前版 NSH 的环境。脚本优先使用 `NSH` 指定的程序或 PATH 中的同版程序。否则下载并校验对应平台的编译器和组件，存放在 `build/nsh/0.11.0`。首次检查还需下载 TypeScript，移动 SDK 单独下载。更新共享界面后重新生成资源。

```sh
python3 scripts/build-nsh.py web test
for app in frontend agent-ui windows/ui; do
  (cd "$app" && npm ci && npm run build)
done
python3 scripts/build-nsh.py android ios
(cd android && ./gradlew -PsbNsh=true :app:assembleDebug)
xcodegen generate --spec apple/project-nsh.yml
```

移动端需要先按 [Android 构建说明](../android/README.md#nsh-节点与订阅列表)和 [Apple 构建说明](../apple/README.md#shared-nsh-workspace)准备依赖。Android 使用 NDK 28.0.13004108，iOS 需 macOS 与 Xcode。Android 默认使用 NSH。兼容构建可传 `-PsbNsh=false` 或使用 `apple/project.yml`。未生成 `public/nsh` 的 Web 构建只显示标准模式。

以下命令把旧版导到临时目录，使用同一份基准程序。C 侧需要 GCC、libyaml、OpenSSL 和 libcurl 开发包。可将 12 换成本机可用的固定 CPU。管理台浏览器基准将 API 拦截到合成数据，最后一条命令另起隔离的 C 静态服务，需要先按主 README 构建 C。

```sh
base=$(mktemp -d)
git archive 47c2742 c frontend config | tar -x -C "$base"
for src in "$base" . . "$base" "$base" .; do
  taskset -c 12 c/bench/run.sh "$src"
done
(cd "$base/frontend" && npm ci && npm run build)
npm install --prefix "$base/tools" playwright@1.64.1
"$base/tools/node_modules/.bin/playwright" install chromium
export SB_EASY_PLAYWRIGHT_PACKAGE="$base/tools/node_modules/playwright"
node frontend/benchmarks/list-benchmark.mjs "$base/frontend/dist" frontend/dist
node frontend/benchmarks/latency-benchmark.mjs "$base/frontend" frontend
python3 frontend/benchmarks/serve-benchmark.py build/c/sb-easy-c-server
```

2026-12-26 的验证覆盖 33 项 C 回归、9 项内存和未定义行为检查、共享组件的 3 项测试、管理台 24 项、Agent UI 6 项、Windows UI 87 项、Android 199 项及 Android 13 模拟器 2 项触屏测试。测试包含管理台更新与回滚、模式切换和启动中途取消。Linux 验证了 7 项测试与 GTK 界面，Apple 验证了 C 核心和 Swift 语法。iOS 尚需 Xcode 编译与设备验证，Windows 尚需原生系统验收。未发布到现有服务。

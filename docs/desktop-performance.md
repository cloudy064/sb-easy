# 桌面客户端与本地控制台复测

以下为引入完整[共享工作台](nsh-workspace.md)之前的基准记录。对照版本为 `47c2742`。以下数据来自同一台 Linux x86-64 开发机。浏览器使用合成节点和模拟响应，未接管真实网络。

| 场景 | 旧版 | 本次构建 | 减少 |
|---|---:|---:|---:|
| Agent 控制台首次进入概览，请求的 JS | 98,786 B | 68,978 B | 30.17% |
| Windows 浏览器客户端首次进入概览，请求的 JS | 293,636 B | 217,688 B | 25.86% |
| Linux 检查 1,024 个节点是否有待同步修改 | 1.414 ms | 0.041 ms | 97.10% |
| Windows 统计插件更新 1,024 条活跃连接 | 10.316 ms | 0.760 ms | 92.63% |

首屏减少的主要原因是把暂时不用的页面推迟到打开时再加载。gzip 估算的 JS 体积分别从 37,351 B 降到 27,243 B，从 100,306 B 降到 76,776 B。体积变化本身无法推算加载时间，局部 CPU 测试也不能推算代理网速。

## 列表和首屏

当前源码需先生成 NSH 资源，再构建管理台、Agent 和 Windows 三个前端。默认进入工作台，旧版基准通过 `?classic=1` 进入经典界面。没有生成资源的构建继续使用标准列表。Agent 控制台在“代理策略”中切换，Windows 客户端在“服务分流”或“节点与订阅”中切换。Agent 按浏览器来源记住选择，Windows 在当前标签页内记住选择。若加载失败，页面自动返回标准列表。

此前的全新浏览器上下文使用标准列表，首次进入概览不请求 NSH。启用紧凑视图后，测试浏览器按需读取 1,984,910 B 的 NSH 资源，包含预压缩的 WebAssembly。缺少流式解压支持时会读取更大的原始文件。已选择紧凑模式的用户再次进入对应页面时会加载 NSH。1440 × 960 的测试窗口中，控制台和 Windows 分别创建了 19 和 18 个节点行元素，其余节点在滚动或搜索时按需显示。Windows 还提供一个跟随服务器的选项。元素数量会随视口和运行时版本变化。

在仓库根目录使用 Node.js 24 和 Playwright 的 Chromium 运行以下命令。脚本截获所有网络请求，只使用本地构建文件和自带的模拟数据。最后一个参数可省略以便仅验证当前版本。

```sh
base=$(mktemp -d)
git archive 47c2742 agent-ui windows/ui | tar -x -C "$base"
python3 scripts/build-nsh.py web
for app in agent-ui windows/ui; do
  (cd "$base/$app" && npm ci && npm run build)
  (cd "$app" && npm ci && npm run build)
done
(cd frontend && npm ci && npm run build)
(cd agent-ui && npm run check && node --test tests/*.test.mjs)
(cd windows/ui && npm test)
npm install --prefix "$base/test-tools" playwright@1.64.0
"$base/test-tools/node_modules/.bin/playwright" install chromium
NODE_PATH="$base/test-tools/node_modules" node scripts/check-desktop-ui.cjs "$base"
```

脚本统计各端首次请求的 JS 原始字节数和逐文件 gzip 字节数，测试搜索末位节点、发出一次模拟切换、跨页面保持模式、查看详情和返回标准模式。额外用隔离的 C Agent 及 Wine 下的 Windows 本地 Web 服务检查了实际资源加载，节点和切换响应仍由模拟接口提供。

## 两个原生函数

Linux 的定时状态检查直接比较四个受本地控制的字段，避免反复复制所有订阅。Windows 的统计插件记录连接已匹配到的行号，计数更新时复用，清空或恢复时使行号失效。测试只统计已建立的连接，首次建立索引的成本在预热阶段发生。

两项基准均可单独构建。Linux 已按 [Linux 指南](../linux/README.md) 配置 CMake 后可运行以下命令。

```sh
cmake --build build/linux-desktop --target linux_sync_benchmark
build/linux-desktop/linux_sync_benchmark
```

Windows 已运行 [Windows 发布构建](../windows/README.md) 后，可在开发者 PowerShell 中执行以下命令。

```powershell
cmake --build build/windows-release --target windows_traffic_benchmark
./build/windows-release/windows_traffic_benchmark.exe
```

本次跨版本数据使用 GCC 16.1.1 与 MinGW-w64 GCC 15.2.0 的 `-O3`，Windows 二进制在 Wine 11.8 下执行。以下命令复用当前版基准文件，单独编译旧版和当前版生产代码。预先按 Linux 指南生成同一个 `build/linux-core` 静态库。若已完成前面的页面测试，可继续使用同一个临时目录。

```sh
base=${base:-$(mktemp -d)}
git archive 47c2742 linux c apple/Core config testdata migrations | tar -x -C "$base"
git archive 47c2742 windows/common.c windows/common.h windows/service | tar -x -C "$base"
cp linux/tests/sync_benchmark.c "$base/linux/tests/"
cp windows/tests/traffic_benchmark.c "$base/windows/tests/"
# 旧版没有基准目标，只为临时目录增加一个独立的可执行文件。
cat >> "$base/linux/CMakeLists.txt" <<'CMAKE'
add_executable(linux_sync_benchmark EXCLUDE_FROM_ALL tests/sync_benchmark.c)
target_link_libraries(linux_sync_benchmark PRIVATE sbl_desktop)
CMAKE
for version in base next; do
  src="$PWD"
  if [ "$version" = base ]; then src="$base"; fi
  cmake -S "$src/linux" -B "$base/linux-$version" -DCMAKE_BUILD_TYPE=Release \
    -DSB_EASY_SINGBOX_BRIDGE_INCLUDE_DIR="$PWD/build/linux-core" \
    -DSB_EASY_SINGBOX_BRIDGE_LIBRARY="$PWD/build/linux-core/libsb_easy_singbox.a"
  cmake --build "$base/linux-$version" --target linux_sync_benchmark --parallel 3
  (cd "$src" && x86_64-w64-mingw32-gcc -O3 -std=c11 -DUNICODE -D_UNICODE \
    -DWIN32_LEAN_AND_MEAN -D_WIN32_WINNT=0x0A00 -Iwindows -Ic/include \
    windows/tests/traffic_benchmark.c windows/service/traffic.c windows/common.c \
    c/src/json.c -o "$base/bench-$version.exe")
  : > "$base/win-$version.out"
  : > "$base/linux-$version.out"
done
export WINEPREFIX="$base/wine" WINEDLLOVERRIDES='mscoree,mshtml='
for version in base next next base base next; do
  taskset -c "${CPU:-12}" wine "$base/bench-$version.exe" >> "$base/win-$version.out"
  taskset -c "${CPU:-12}" "$base/linux-$version/linux_sync_benchmark" >> "$base/linux-$version.out"
done
python3 - "$base" <<'PY'
import pathlib, statistics, sys
for file in sorted(pathlib.Path(sys.argv[1]).glob('*.out')):
    samples = list(map(float, file.read_text().split()))
    assert len(samples) == 45
    print(file.name, statistics.median(samples), 'ms')
PY
```

在 CPU 12 不可用时，将 `CPU` 设为本机可用的同一个逻辑核心。每版运行三次，每次预热三轮并记录十五轮，表中取四十五轮的中位数。Linux 使用 4 组各 256 个节点，每轮连续检查 20 次再取单次平均值，最后修改末尾节点验证检测仍有效。Windows 使用 256 个不同的主机，每个主机 4 条连接，每轮验证每行的累计下载量。此处未验证原生 Windows 上的 MSI 安装、真实网络吞吐或 Linux 桌面的系统授权对话框。

# 客户端下载渠道

管理中心的「下载」默认展示 GitHub 常规发布。切换到「测试预览」可查看最新核验的预览安装包。选择只保存在当前浏览器，设备更新策略保持不变。常规发布中的 Android 1.4.1 使用测试证书。Windows 和 Linux 预览包尚无发布者签名。

## Android 安装包

当标签对应源码的 `development.android.nsh_packages` 为 `true`，预览清单会校验六份 APK。Android 8.0 及以上可用 NSH 的 ARM64、ARMv7、x86_64 和三架构通用版。32 位 x86 使用原生列表。Android 7.0 用户可选 `legacy-universal`，该兼容包包含四种架构和原生列表。两种构建的最低系统版本不同，分别提供包信息文件。手动下载清单不参与签发应用内更新。

## 发布后同步清单

管理员在发布 GitHub 预览版后，保留已验收的本地安装包、应用源码归档和 `SHA256SUMS.txt` 于 `dist/<标签>/`，也可指定 `--directory`。源码应使用该标签对应提交的 `git archive`，归档及顶层目录名遵循 `sb-easy-<标签>-source.tar.gz` 和 `sb-easy-<标签>/`。单平台包也支持去掉标签末尾的 `-preview.N`。

在仓库根目录执行以下命令。省略 `--write` 可先检查再写入。

```sh
python3 scripts/client-release.py sync-preview v1.4.0-preview.2 android windows --write
python3 scripts/client-release.py sync-preview v1.1.0-preview.2 linux --write
python3 scripts/client-release.py check
python3 scripts/client-release.py verify-published
git diff -- config/client-releases.json
```

工具会核对 GitHub 仓库、预发布标记、标签提交、源码归档内的提交和版本信息、本地校验清单，以及每个安装包的大小和 SHA-256。它只更新所选平台的 `previews`，拒绝降版或替换已收录标签的文件。任一步失败都保留原清单。常规发布需单独审查并维护 `published`，禁止将未签名预览版标为稳定版。

核对改动后，再将清单一同构建并部署到管理中心。前端读取构建时清单，浏览器无需访问 GitHub API。核验摘要只能确认文件一致，发布者签名和真机验收仍要单独检查。

## 回归测试

```sh
python3 scripts/test-client-release.py
npm --prefix frontend run build
node scripts/test-client-release-ui.cjs
```

浏览器用例需安装 Playwright 和 Chromium，可用 `SB_EASY_PLAYWRIGHT_PACKAGE` 和 `SB_EASY_CHROMIUM` 指定路径。测试在隔离页面中加载构建结果，检查中英文、手机宽度、渠道切换与记忆、源码链接和各安装包的校验值。

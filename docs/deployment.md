# sb-easy 部署与运维（生产拓扑）

中心提供管理面板和配置同步。各设备在本机运行 sing-box，按共享 Default 和设备 patch 处理代理流量。详见[配置同步协议](config-sync.md)。

中心宿主机和设备使用同一个 Tailscale 内网。宿主机通过系统 Tailscale 客户端注册，受管设备可启用 sing-box 内嵌的 Tailscale。面板的设备授权和 Tailscale 的网络授权各自管理。详见 [Tailscale 接入步骤](tailscale.md)。

## 一、部署服务器端（Docker）

镜像本机构建后传输（小内存服务器别在上面编译，会 OOM）：

```sh
# 本机构建（Docker Hub 不通就加 --build-arg 指镜像源，见 README）
docker build -t sb-easy:latest .
# 传到服务器
docker save sb-easy:latest | gzip -1 | ssh root@SERVER 'gunzip | docker load'
```

服务器上 `/root/workspace/sb-easy/`：

使用仓库的 `docker-compose.yml`，将 `panel.example.com` 的 DNS 指向服务器，
开放 TCP 80/443。生成初始 `.env`（权限 0600，不入库）：

```sh
python3 scripts/configure-https.py --domain panel.example.com
```

默认 Compose 以配置中心模式运行。
首次配置后运行 `docker compose up -d`；面板为 `https://panel.example.com`，
用户名 `admin`，初始密码在 `.env` 的 `ADMIN_PASSWORD` 中。已有 `.env` 时保留
原 `JWT_SECRET`，补齐 `PANEL_DOMAIN`、强密码和 `BIND_ADDR=127.0.0.1:51821`；
生成脚本会拒绝覆盖现有文件。

默认 Caddy 使用公网 CA 自动签发/续期证书，HTTP 请求重定向到 HTTPS；
它通过 loopback 访问面板并转发 WebSocket。`caddy_data` 卷保存证书和账号状态，
应随部署备份。配置参见 [deploy/Caddyfile](../deploy/Caddyfile) 和
[Caddy 自动 HTTPS 文档](https://caddyserver.com/docs/automatic-https)。
没有域名或 80/443 不可达时，不能完成公网自动签发。

已有 HTTPS 反向代理时，只启动 `docker compose up -d sb-easy`，将该代理指向
`127.0.0.1:51821` 并开启 WebSocket 转发。`PUBLIC_SERVER` 与 `CORS_ORIGINS`
保持公网 HTTPS 来源，勿将 51821 暴露公网。本机开发可直接以 C 二进制绑定
loopback 临时端口运行；开发环境的明文入口不用于远程设备或 OIDC。

客户端安装包不由管理服务器托管。“客户端下载”页面根据
`config/client-releases.json` 提供已发布的 APK、MSI、ZIP、对应源码和校验值，
同时单独显示尚未发布的源码版本。发布新包后运行
`python3 scripts/client-release.py verify-published` 校验资产，再更新下载清单。

## 二、加一个 agent 端点

1. **面板里添加设备**：Devices → 添加设备，填写名称，默认使用共享 **Default**。设备专属修改在设备详情的 patch 中管理。
2. **拿一次性授权码**：复制页面给出的 `AGENT_ENROLLMENT_CODE` 安装命令。Android App 扫描同一个二维码，授权逻辑完全一致。
3. **端点上跑 agent**（Docker，同一镜像）：
   ```sh
   AGENT_UI_PASSWORD=$(openssl rand -hex 24)
   docker run -d --name sb-easy-agent --restart unless-stopped \
     --network host --cap-add NET_ADMIN --device /dev/net/tun \
     -e SB_EASY_SERVER=https://panel.example.com \
     -e AGENT_ENROLLMENT_CODE=<一次性设备授权码> \
     -e AGENT_UI_PASSWORD="$AGENT_UI_PASSWORD" \
     -v "$PWD/agent-data:/app/data" \
     sb-easy:latest sb-easy agent
   ```
   注意命令是 `sb-easy agent`（容器 CMD 整体替换，需带上 `sb-easy`）。
   agent 首次启动会换取并在挂载的数据目录中保存长期设备凭据，后续重启不再使用一次性授权码。已有 `AGENT_TOKEN` 部署仍兼容。
4. agent 启动后从中心拉取配置。面板设备页显示最近上报状态。启用 Tailscale 的设备完成注册后可在 Tailscale 管理控制台查看其内网地址。

Agent 本地管理页默认监听 `0.0.0.0:51822`，访问
`http://AGENT_IP:51822`，用户名默认 `admin`，密码为上面的
`AGENT_UI_PASSWORD`，在独立登录页完成登录。可通过
`AGENT_UI_BIND`/`AGENT_UI_USERNAME` 调整。
该端口是明文 HTTP，只应通过可信 LAN/VPN 访问或放到 TLS 反向代理后，并用防火墙限制来源。

## 三、中心化配置同步
新版 C Agent 在原有轮询周期（默认约 10 秒）同步 `/api/agent/config-state`。
服务端保存 Default、设备 patch 和设备运行设置，客户端先持久保存本地修改再定时上报。
Default 更新后，未被设备 patch 覆盖的字段在下次同步时生效；空 patch 设备完全继承默认。
冲突不会静默覆盖，客户端保留待提交修改并提示处理；配置校验失败时继续使用上次可用配置。

旧设备通过 `/api/agent/config` 的 ETag 下载继续兼容。首次接入新协议时将旧 Profile
差异迁移到设备 patch；原生客户端按各自后台调度周期同步，Apple 还受系统生命周期限制。

### 代理用户与多节点额度

默认镜像的中心和 Agent 均嵌入 sing-box 1.14.3。管理员在“代理用户”中先配置
节点的对外地址和独立 SS2022 监听端口，再创建用户、设置总额度/期限/设备上限并分配
节点；发出的领取链接用于用户自助创建设备订阅。该端口需要按部署环境开放 TCP 和 UDP，
不能与已有入站端口重叠。

仅实际启动租约执行器并上报能力的 Linux 嵌入 Agent 可以承载这些用户。
配置中心负责授权，由分配的代理节点监听入站。
普通桌面/移动客户端与外部核心构建不承载服务端配额。
用户授权独立于配置同步，每 10 秒续租；失联后已有连接也在短租约到期时关闭。
崩溃后未用完的已分配额度不会自动退回，避免多节点重复花费；中心重启、时钟变化
和重置周期会先等待旧授权失效。面板分别展示实际已报告流量与已分配额度，详见
[代理用户租约协议](proxy-user-leases-v1.md)。

## 四、运维
- **凭据**：服务器 `/root/workspace/sb-easy/.env`（JWT_SECRET / ADMIN_PASSWORD）。首次登录后在
  Users 页改密码。
- 在项目根目录运行 `./scripts/backup.sh` 在线备份 `./data/sb-easy.db`。定时任务、校验与恢复步骤见[整库备份指南](database-backup.md)。
- **安全**：随机 `JWT_SECRET`；强 admin 密码；Clash API 监听 `127.0.0.1`；公网部署收紧
  `CORS_ORIGINS` 与防火墙。
- **健康**：容器 healthcheck + `restart: unless-stopped`，重启/宕机自恢复。

### 平台代理测速

在“代理”页面可以测一个节点，或点击“全部测速”检测所有已启用节点。平台按保存的节点配置启动独立的 sing-box，通过该节点向 `https://www.gstatic.com/generate_204` 发起 HTTPS 请求。显示的毫秒数包括建立连接和完成请求的时间。单次连接超过 6.5 秒会记为未连通。测速进程启动失败或暂时不可用时会保留上次结果。

默认由面板调用镜像内的 `sing-box`，无需设备在线。如果面板容器的网络无法访问节点，可以在同一服务器上运行镜像中的 `sb-easy-c-probe /run/sb-easy/node-probe.sock`，让它使用服务器网络。把同一个私有目录挂载到面板和测速容器，在面板设置 `SB_EASY_PROBE_SOCKET=/run/sb-easy/node-probe.sock`。两个进程需要有权访问该套接字。若服务器已有按路由标记直连的规则，可在测速容器设置与该规则匹配的 `SB_EASY_PROBE_ROUTING_MARK`，并授予设置该标记所需的网络能力。

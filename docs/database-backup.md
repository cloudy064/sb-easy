# 配置中心的数据库备份与恢复

设置页的 JSON 导出适合转移节点、订阅和部分应用设置。迁移整个中心或恢复共享配置、
设备个性设置、账号和历史记录时，请使用下面的 SQLite 整库快照。快照不含 `.env`、
外部证书、上传目录或设备本地缓存，请按部署情况分开保管。

## 建立快照

在运行中心的 Linux 主机、Compose 项目根目录执行。需要 Python 3.9 以上及其 SQLite 模块，
以及当前中心版本对应的 `migrations/` 目录。默认的宿主机文件是 `./data/sb-easy.db`，
容器内对应 `/app/data/sb-easy.db`。自定义路径时，先核对挂载关系，再设置
`SB_EASY_DB` 指向**宿主机**上的实际数据库文件。脚本不读取 `.env`。

```sh
./scripts/backup.sh
./scripts/backup.sh status
```

第一条命令读取在线 SQLite 快照，包含已提交到 WAL 日志的改动。随后压缩、重新解压，
核对 SHA-256、SQLite 完整性、外键、迁移版本和共享默认配置。验证通过才发布新的
`.db.gz` 和同名 `.sha256`，再轮转旧快照。运行时请留出解压空间。备份目录须由运行账号
管理，其他用户不可写。新目录权限为 0700，文件为 0600。
**压缩包未经加密且含凭据**，请放在受保护的存储中，异地备份时将校验值另存到可信位置。

第二条命令重新校验最近一份完整归档，输出 JSON，包括归档名、SHA-256、解压大小、
数据库迁移版本、设备和配置数量、保留份数。文件名中的时间为 UTC。最近快照校验通过
仅说明该文件可读，还应结合时间和定时任务退出状态检查有无漏跑。失败时命令返回非零。

| 环境变量 | 默认值 | 用途 |
| --- | --- | --- |
| `SB_EASY_DB` | `./data/sb-easy.db` | 在线数据库文件 |
| `SB_EASY_BACKUP_DIR` | `./backups` | 每个中心使用独立目录 |
| `SB_EASY_BACKUP_KEEP` | `14` | 保留最近几份，至少 1 份。仅轮转新版工具生成的成对文件 |
| `SB_EASY_BACKUP_MAX_BYTES` | `8589934592` | 解压上限 8 GiB。大型数据库可在备份和恢复时同时调高 |

## 每日自动备份

选择一种定时方式，避免同时启动多套轮转任务。首次启用前，先手动在线备份和校验一次。

### Docker Compose 定时服务

默认部署可在项目根目录执行下列命令。先确认使用默认的 `./data/sb-easy.db` 和 `./backups`，以及当前版本的脚本和迁移文件。自定义部署请按实际路径调整挂载和权限。服务使用只读数据库目录，无网络权限，仅向备份目录写入。Docker 首次启动需要拉取 Python 镜像。

```sh
SB_EASY_BACKUP_UTC=03:30 SB_EASY_BACKUP_KEEP=14 docker compose -f docker-compose.yml -f deploy/backup.compose.yml up -d --no-deps sb-easy-backup
docker compose -f docker-compose.yml -f deploy/backup.compose.yml logs --tail=5 sb-easy-backup
./scripts/backup.sh status --max-age-hours 36
```

默认每天 UTC 03:30（北京时间 11:30）。长期自定义时间和份数时，请将两个变量写入受保护的 Compose 环境文件。首次运行和重启时，若最近计划时间之后没有完整的归档和校验文件，就立即补一份。当天已有新快照时跳过。遇到数据库暂时不可用等错误会每 5 分钟重试。监控命令会重新校验最近一份备份，时间超限或内容损坏都会返回失败。

如果 SQLite 无法从只读挂载打开 WAL，请在宿主机运行下面的命令，使用有权读取在线数据库的账号。省略 `--once` 时进程常驻。升级、更换备份路径或恢复前先停止旧任务，保留升级前的快照。升级后使用与新数据库版本匹配的脚本和迁移文件重新创建任务。

```sh
./scripts/backup.sh run --at 03:30 --once
docker compose -f docker-compose.yml -f deploy/backup.compose.yml stop sb-easy-backup
```

### 主机 crontab

先在目标主机手动运行一次。确认可用后，在同一账号的 `crontab -e` 加入下行，
将示例路径改为实际项目根目录。此例每天按服务器时间 03:30 运行，保留 14 份。
管理页“设置 → 中心数据库完整备份”可生成其他时间和保留份数的命令。

```cron
30 3 * * * cd /opt/sb-easy && SB_EASY_BACKUP_KEEP=14 ./scripts/backup.sh
```

使用非默认数据库或备份目录时，把对应的环境变量也写进定时任务。以定时任务日志或
主机的任务监控工具跟踪失败。不要把整库文件放在 Web 静态资源目录。

## 恢复演练

执行 `./scripts/backup.sh list` 按时间从新到旧列出成对的归档和校验文件。列出文件时不解压。可指定文件，也可用 `--before` 选择不晚于指定时刻的最近一份，必须写明时区。管理页可以按浏览器本地时间生成 UTC 命令。

```sh
./scripts/backup.sh verify --before 2026-12-12T16:00:00+08:00
./scripts/backup.sh restore --before 2026-12-12T16:00:00+08:00 --into ./data/recovered
```

选中的快照校验失败时会停止。若需锁定一次校验的结果，使用该归档的准确路径与可信的 `--sha256`。恢复演练请隔离外部告警接收端和真实设备，避免重放旧事件或命令。

将下面的 `FILE` 换成实际归档名，保留旁边的校验文件。仅恢复来源可信的备份。
如果采用早期没有校验文件的归档，或需要独立校验，可在 `verify` 和 `restore` 两个命令
后加 `--sha256` 和从可信记录取得的 64 位小写摘要。同目录校验值只能帮助发现意外损坏。

```sh
./scripts/backup.sh verify backups/FILE.db.gz
./scripts/backup.sh restore backups/FILE.db.gz --into ./data/recovered
```

`verify` 在临时目录内解压校验，完成后删除临时文件。`restore` 重新执行校验，只会把
已通过校验的文件保存到全新目录 `./data/recovered/sb-easy.db`。如果目录已经存在，
请换一个空闲名称。恢复演练不停止服务，不覆盖原库，也不接触其 WAL 和 SHM 文件。
请在隔离环境检查目标版本启动和业务数据，尤其是升级旧快照时。检查数量符合预期后再切换。

## 维护窗口内切换与回退

以下步骤针对仓库的默认 Docker Compose 部署。切换会暂时中断中心，恢复到较早的时间点
会丢失该时刻之后的写入，还可能恢复已撤销的授权或旧配额。先暂停写入与定时任务，
保存当前配置，记录原先的数据库路径，并把当前库另做一份独立快照。保留原文件及其日志。

1. 确认恢复文件存在、容器运行账号可读写恢复目录。运行 `docker compose stop sb-easy`。
2. 在项目的 `.env` 设置 `DATABASE_URL=sqlite:/app/data/recovered/sb-easy.db?mode=rwc`。
   确认启动环境没有覆盖这个变量。核对拼写，路径错误可能导致服务创建空库。
3. 运行 `docker compose up -d --no-deps sb-easy` 和 `docker compose ps sb-easy`。
   检查健康状态、管理员登录、设备、共享默认配置、个性设置、权限和配额。
4. 验收通过后，更新定时任务的 `SB_EASY_DB=./data/recovered/sb-easy.db`，
   执行一次新库备份与校验，再恢复业务写入和定时任务。
5. 验收失败时停止中心，在 `.env` 恢复之前的数据库路径，重新执行第三步，
   同步还原定时任务的数据库路径。保留本次恢复目录供排查。

整个过程无需删除、移动或覆盖原数据库、`-wal` 或 `-shm` 文件。

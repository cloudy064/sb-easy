# sb-easy Agent UI

The local Agent console is an independent Svelte application. The C11 agent
does not compile HTML, CSS, or JavaScript into its executable; it only exposes
the authenticated `/api/*` contract and serves the static directory selected by
`AGENT_UI_PATH`.

The [shared NSH workspace](../docs/nsh-workspace.md) opens by default when
the local assets are packaged. Choose 经典界面 to reach all original controls
and 工作台 to return. Loading a URL with `?classic=1` starts the classic UI.

The overview starts with one `/api/status` read. Open 代理策略 to change the
active node or 路由测试 to check how a URL is routed. 设备设置 manages this
device's settings. 运行配置 shows pending changes and conflicts. Use 查看配置
there to fetch the current runtime JSON. Unsaved edits prompt before leaving
the page.

Build [the C agent](../c/README.md) first. For a new device, set `SB_EASY_SERVER`
and `AGENT_ENROLLMENT_CODE` before starting the agent.

```sh
python3 ../scripts/build-nsh.py web test
npm ci
npm run check
npm run build

export AGENT_UI_PASSWORD='use-a-strong-local-password'
export AGENT_UI_PATH="$PWD/dist"
../build/c/sb-easy-c-agent
```

For frontend development, run `npm run dev`. Vite listens on port 51823 and
proxies `/api` and `/health` to an Agent listening on `127.0.0.1:51822`.

The production Docker image installs the build output at
`/usr/share/sb-easy/agent-ui`, and sets `AGENT_UI_PATH` accordingly. A native
build without this setting serves the API only. Operators
can replace that directory with another compatible UI without rebuilding the
service process.

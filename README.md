# CPA AiWork

AiWork（DTCoder）provider 插件，为 [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI)（含 EasyCLIProxyAPI 分发版）接入 AiWork 站点（国内 `aiwork.dtagi.cn` 与海外 `aiwork.dtagi.ai`）：

- **设备码浏览器登录**：`/login/start` 生成 `https://…/account/auth/device?user_code=…` 授权链接，`/login/poll` 轮询完成登录；登录后自动完成 token 校验、Router Key 换取、入池确认（`GET /v1/models`）与模型快照预热。
- **本机登录态捕获**：从本机 AiWork 桌面端 / CLI 配置直接捕获已有账号（CN / Overseas 两套目录与配置格式均已适配）。
- **OAuth token 轮换与续期**：单飞刷新（1 分钟轮换缓存）、可选 Router Key 重换、刷新结果回写本机桌面端 `.env`。
- **额度快照**：`/credits` 探测剩余积分与用量，供宿主调度使用。
- **每日自动签到**（仅国内站点，海外部署无签到活动）：Asia/Shanghai 业务日基准时间 ±3 小时随机错峰，单账号单日一次，结果记录可在面板查看；海外账号自动跳过并显示"无签到"。
- **账号资料回填**：面板优先显示昵称，缺失时经 `user/me` 回填昵称 / 脱敏邮箱 / 脱敏手机号（token 失效会先轮换一次再重试）。
- **WorkBuddy 风格控制面板**：三 Tab（概览与凭证 / 用量与积分统计 / 配置）+ 登录弹窗，部署在 `/v0/resource/plugins/cpa-aiwork/panel`。
- **JSON 账号批量导入导出**：面板内预览合并（不覆盖既有值）、按站点导出。

## 安装

### 方式一：插件商店

CLIProxyAPI 已内置插件商店。合并入官方商店后，直接在管理面板的插件商店里安装；或手动把本仓库加入商店来源：

```yaml
plugins:
  enabled: true
  dir: "plugins"
  store-sources:
    - "https://raw.githubusercontent.com/nuoyazhizhou/cpa-aiwork/main/registry.json"
  configs:
    cpa-aiwork:
      enabled: true
```

然后调用 `POST /v0/management/plugin-store/cpa-aiwork/install`，宿主会下载对应平台的 release zip、校验 `checksums.txt`、写入动态库并热重载。

### 方式二：手动安装

从 [Releases](https://github.com/nuoyazhizhou/cpa-aiwork/releases) 下载对应平台的 zip（`cpa-aiwork_<版本>_<goos>_<goarch>.zip`），解压出的动态库放到宿主插件目录：

| 平台 | 目录 | 文件 |
| --- | --- | --- |
| Windows x64 | `plugins/windows/amd64/` | `cpa-aiwork.dll` |
| Linux x64 / arm64 | `plugins/linux/amd64/` `plugins/linux/arm64/` | `cpa-aiwork.so` |
| macOS arm64 / x64 | `plugins/darwin/arm64/` `plugins/darwin/amd64/` | `cpa-aiwork.dylib` |

也可使用安装脚本（自动按 `internal/aiwork/VERSION` 命名）：

```powershell
# Windows
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -CoreDir "C:\path\to\cpa-core"
```

```bash
# Linux / macOS / Git Bash
scripts/install.sh /path/to/cpa-core
```

最后在 `config.yaml` 中启用（或经管理 API 设置）：

```yaml
plugins:
  enabled: true
  dir: "plugins"
  configs:
    cpa-aiwork:
      enabled: true
      priority: 1
      # 插件自有配置（均为可选）
      auto_checkin_enabled: true   # 每日自动签到（仅国内站点）
      auto_checkin_time: "09:00"   # 业务日基准时间（Asia/Shanghai）
      checkin_transport: "http"    # 签到通道：http（默认）
      max_concurrency: 3           # 刷新/探测并发数
```

## 使用

1. 打开面板：`http://<host>:8317/v0/resource/plugins/cpa-aiwork/panel`（免鉴权，敏感操作经同源管理密钥走 `/v0/management/...`）。
2. 首次使用点"登录"，选择国内 / 海外站点，浏览器完成设备码授权；或在"配置"页开启"本机捕获"直接读取桌面端登录态。
3. "刷新"拉取额度、签到状态与模型快照；"签到 / 续期 / 桌面端切换"按账号操作，工具栏支持批量。

### Management API（节选）

所有路由在 `/v0/management/plugins/cpa-aiwork/` 下，需要管理密钥：

- `GET /dashboard[?refresh=1]` — 账号列表（额度 / 签到状态 / 模型快照 / 资料）、调度器视图、配置
- `GET /usage[?refresh=1]` — 用量与积分统计（概览 / 分站点 / 分账号 / 签到记录 / 模型去重）
- `GET /models[?auth_id=]` — 模型列表；带 `auth_id` 返回单账号模型明细
- `POST /login/start`、`GET /login/poll`、`POST /login/cancel` — 设备码登录
- `POST /renew`、`POST /credits`、`POST /checkin` — 续期 / 刷新额度 / 手动签到
- `POST /transfer/preview`、`POST /transfer/export`、`POST /transfer/import` — 账号导入导出
- `GET/PUT /settings`、`POST /switch-desktop`、`POST /capture-local` — 配置与桌面端操作

完整路由与字段说明见 `docs/`（随开发文档维护）。

## 构建

插件为原生 c-shared 动态库（C ABI，`-buildmode=c-shared`），需要 Go ≥ 1.27 与 C 工具链：

```powershell
# Windows（需要 mingw-w64 gcc）
powershell -ExecutionPolicy Bypass -File scripts\build.ps1
```

```bash
# Linux / macOS（gcc / clang）
scripts/build.sh
```

本地打包为商店布局（zip 根目录直接放动态库 + `checksums.txt`）：

```bash
scripts/package.sh            # 当前平台
GOOS=linux GOARCH=arm64 CC=aarch64-linux-gnu-gcc scripts/build.sh
scripts/package.sh            # 产物在 dist/
```

推送 `v*` tag（如 `v0.3.4`，需与 `internal/aiwork/VERSION` 一致）时，GitHub Actions 会自动构建 windows/amd64、linux/amd64、linux/arm64、darwin/arm64、darwin/amd64 五个产物并发布 release（见 `.github/workflows/release.yml`）。

## 发布到插件商店

1. 推送版本 tag → CI 产出 `<pluginID>_<version>_<goos>_<goarch>.zip` + `checksums.txt` 并创建 GitHub release。
2. 在 [CLIProxyAPI-Plugins-Store](https://github.com/router-for-me/CLIProxyAPI-Plugins-Store) 的 `registry.json` 中加入本插件条目（见根目录 `registry.json`，字段：`id` / `name` / `description` / `author` / `repository` / `version` / `tags`…），提交 PR。
3. 合并后用户即可在商店内一键安装；宿主安装时按 latest release 资产下载并校验 sha256。

## 目录结构

```
cpa-aiwork/
├── cmd/cpa-aiwork/        # 入口（导出 cliproxy_plugin_init）
├── internal/plugin/       # ABI 运行时：注册 / 能力声明 / 路由分发
├── internal/aiwork/       # 业务实现：凭据、登录、刷新、签到调度、面板、执行器
│   └── assets/panel.html  # 内嵌面板（go:embed）
├── web/panel_template.html# 面板编辑源（注入样式后生成 assets/panel.html）
├── scripts/               # build / package / install（PowerShell + bash）
├── registry.json          # 插件商店 registry 条目
└── .github/workflows/     # tag → 多平台 release
```

## License

[MIT](LICENSE)

# `cpa-aiwork` 插件设计文档（AiWork CN / Overseas）

> **状态**：设计定稿（待实施）
> **范围**：为 `C:\Program Files\AiWorkCN` 与 `C:\Program Files\AiWorkOverseas` 提供类似 `cpa-workbuddy` 的 CLIProxyAPI（CPA）原生插件能力，优先保障 **网关转发、登录状态维持、自动签到** 三大核心能力，同时定义 **JSON 导入导出** 与 **桌面端登录态切换** 的统一契约。
> **参考基线**：`CLIProxyAPI`、`cpa-workbuddy`、`omc-workbuddy-oauth`、`CLIProxyAPI-freetier2api-plugin`（含 `trae` / `traecli`）、`Loomy2api-CPAMC`、`cockpit-tools`。

---

## 1. 背景与目标

### 1.1 目标对象差异矩阵（已本机实测）

`AiWorkCN` 与 `AiWorkOverseas` 均为 Alipay / Ant Group 的 **DTCoder（AiWork）**（基于 VS Code `1.123.2` 二开，内置 `DTCoder`、`cline-*` 扩展与原生 `agentix` 守护进程/CLI）。

| 维度 | `aiwork-cn`（国内版） | `aiwork-overseas`（海外版） |
|---|---|---|
| 安装路径 | `C:\Program Files\AiWorkCN` | `C:\Program Files\AiWorkOverseas` |
| `product.json` flavor / 版本 | `external` / `1.26504.11` | `overseas` / `1.26504.7` |
| `product_distribution` | `"external"` | `"global"` |
| URL 协议 / 用户目录 | `dtcoder-external` / `%APPDATA%\DTCoderCN` | `dtcoder-overseas` / `%APPDATA%\DTCoder-Overseas` |
| Agentix 运行时状态目录 | `%USERPROFILE%\.agentix` | `%USERPROFILE%\.agentix-global` |
| 原生 CLI / Daemon | `AppData\Roaming\AiWorkCN\program\bin\aiworkcn.exe`、`dtcodercn.exe` | `AppData\Roaming\AiWorkOverseas\program\bin\aiworkcli.exe`、`dtcodercli.exe` |
| 认证 / Web 基址 | `https://aiwork.dtagi.cn` | `https://aiwork.dtagi.ai` |
| Router API 基址 | `https://aiwork-api.dtagi.cn/v1`（`openai-completions`） | `https://aiwork-api.dtagi.ai/v1`（`openai-completions`） |
| 默认语言 | `zh-CN` | `en-US` |
| 默认模型前缀 | `aw-cn/` | `aw-ai/` |

### 1.2 本机登录态落盘结构（非敏感键名）

两版都在各自的 Agentix 状态目录（`~/.agentix` 或 `~/.agentix-global`）下维护三份关键文件：

1. **`config.json`**：
   - `aiwork.external_auth`：`base_url`、`web_url`、`client_id`、`access_token`、`refresh_token`、`expires_in`（默认 `7200`）、`expires_at`、`accept_language`（敏感值通过 `${ENV_VAR}` 占位符引用）
   - `aiwork.router_auth`：`mode: "external"`、`exchange_url`、`service_base_url`、`provider_ids`、`login_env`
   - `aiwork.active_login`：`owner_distribution`、`auth_environment`、`login_revision`、`endpoint_manifest_epoch`、`login_env`、`deployment_binding`
   - `models.aiwork-router`：`base_url`、`api: "openai-completions"`、`api_key: "${AGENTIX_CONFIG_MODELS_AIWORK_ROUTER_API_KEY}"`
   - `diagnostics.identity`：`user_id`、`nick_name`、`email`、`login_provenance`（含 `provider: "dtcoder_gateway"`、`credential_ref`、`credential_fingerprint`）
2. **`.env`**：
   - `AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_CLIENT_ID`
   - `AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_ACCESS_TOKEN`
   - `AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_REFRESH_TOKEN`
   - `AGENTIX_CONFIG_DTCODER_EXTERNAL_AUTH_ACCESS_TOKEN` / `REFRESH_TOKEN` / `EXPIRES_AT`（CN 版存在）
   - `AGENTIX_CONFIG_MODELS_AIWORK_ROUTER_API_KEY`
   - `AGENTIX_IDENTITY_PROOF_DTCODER_GATEWAY_<uuid>`
3. **`auth.json`**：`{"entries": [...]}`。

> **关键约束**：`DTCoder` 扩展启动时会执行 `agentixLocalAuthDriftWitness` 漂移校验，因此**切换桌面端登录态时必须成组同步** `config.json` + `.env` + `auth.json`，不可只替换单个 token。

---

## 2. 总体架构设计

采用 **Go `-buildmode=c-shared` 原生 CPA 插件**（对标 `cpa-workbuddy` 的完整工程结构），按职责划分为以下模块：

```mermaid
flowchart LR
    CPA["CLIProxyAPI Host<br/>(ABI v1 / schema 10+)"] <--> ABI["cmd/cpa-aiwork<br/>cgo 边界"]
    ABI --> RT["internal/plugin<br/>RPC 分发 / 生命周期"]
    RT --> SVC["internal/aiwork<br/>Service / 站点参数化"]
    SVC --> AUTH["auth / refresh<br/>单账号锁 + 1m 缓存"]
    SVC --> GW["executor<br/>OpenAI 透传 + SSE"]
    SVC --> SCHED["scheduler<br/>±3h 抖动 / UTC+8"]
    SVC --> TRANS["transfer<br/>JSON 预览/导出/导入"]
    SVC --> SW["desktop_switch<br/>Journal 事务切换"]
    SCHED --> ACP["CheckinTransport A<br/>本地 aiwork{cn,cli} ACP"]
    SCHED -.-> HTTP["CheckinTransport B<br/>纯 HTTP（抓包后替换）"]
    GW --> HOSTHTTP["host.http.do<br/>hostGuard + safeRedirect"]
    AUTH --> HOSTHTTP
```

### 2.1 对标来源取舍（只抄最优实践）

| 能力 | 采用来源 | 取舍原因 |
|---|---|---|
| 插件 ABI / 面板挂载 / 宿主回调 | `CLIProxyAPI` + `cpa-workbuddy` | 成熟稳定，面板直接挂 `/v0/resource/plugins/cpa-aiwork/panel` |
| 网关转发 | **直接透传 `aiwork-api.dtagi.{cn,ai}/v1`** | AiWork 本身是标准 `openai-completions`，**无需**像 WorkBuddy/Trae 那样逆向私有聊天协议 |
| 登录状态维持 | `cpa-workbuddy`（[refresh.go](file:///c:/git_work/AI-API/cpa-workbuddy/internal/workbuddy/refresh.go)） | 提前 `5m` 续期 + 按账号互斥锁 + `1m` 旋转结果缓存，彻底防止并发刷废 `refresh_token` |
| 自动签到调度 | `cpa-workbuddy`（[scheduler.go](file:///c:/git_work/AI-API/cpa-workbuddy/internal/workbuddy/scheduler.go)） | `UTC+8` 日界线 + `±3h` 随机抖动分片 + `uncertain submission` 防重提交 |
| 自动签到判定坑点 | `CLIProxyAPI-freetier2api-plugin`（[trae/tasks.go](file:///c:/git_work/AI-API/CLIProxyAPI-freetier2api-plugin/internal/vendors/trae/tasks.go)） | 先查状态防重复 claim 假成功、区分设备级限流、预查瞬时失败不阻断、领奖后补查余额、`flexInt64` 宽容解码 |
| 模型生命周期 | `CLIProxyAPI-freetier2api-plugin` | `ExecutorModelScope: "oauth"` + `model.for_auth`，删号即清模型，无幽灵模型 |
| 出网安全加固 | `Loomy2api-CPAMC` | `hostGuard` 域名白名单 + `safeRedirect` 阻止跨站重定向泄 token |
| OAuth state 密封 | `omc-workbuddy-oauth` | AES-256-GCM 密封 `state`（`0600` 密钥文件） |
| 桌面端切换事务 | `cockpit-tools`（`workbuddy_switch_journal`） | 停进程 → 预写快照 + SHA-256 → 原子替换 → 失败反向回滚 → 重启 |

### 2.2 目录结构规划

```text
cpa-aiwork/
├── cmd/cpa-aiwork/
│   ├── main.go               # cgo 导出: cliproxy_plugin_init, aiworkPluginCall, Free, Shutdown
│   ├── native.c
│   └── native.h
├── internal/
│   ├── plugin/
│   │   └── runtime.go        # ABI v1 路由、生命周期、64 MiB 限额、管理端/资源挂载
│   └── aiwork/
│       ├── site.go           # CN / Overseas 站点配置与域名白名单
│       ├── config.go         # 插件配置 (YAML + data/cpa-aiwork/config.json 持久化)
│       ├── credentials.go    # AuthData、schema v1、身份哈希 [site,uid]、脱敏
│       ├── capture_local.go  # 从 ~/.agentix{,-global} 读取本地登录态
│       ├── refresh.go        # OAuth 刷新 + Router Key 重换 + single-flight + 1m 缓存
│       ├── transport.go      # host.http.do 封装 + hostGuard + safeRedirect
│       ├── executor.go       # OpenAI 非流式/流式 SSE 转发 + 429 冷却
│       ├── models.go         # model.for_auth 动态发现 + 前缀/别名/禁用过滤
│       ├── checkin.go        # CheckinTransport 接口 + ACP 实现 + HTTP 预留实现
│       ├── scheduler.go      # 每日 ±3h 抖动排期、UTC+8 切日、防重状态持久化
│       ├── quota.go          # account/snapshot 额度归一化 + 额度阈值守卫
│       ├── transfer.go       # JSON 预览/导出/导入、去重、非破坏合并
│       ├── desktop_switch.go # 桌面端切换 + Journal 崩溃回滚事务
│       ├── panel.go          # 管理端 HTTP 路由注册
│       └── assets/panel.html # 单文件控制台 UI
└── registry.json             # CPA 插件商店清单
```

---

## 3. 核心模块详细设计

### 3.1 统一凭证 JSON Schema（`cpa-aiwork-account/v1`）

```json
{
  "schema": "cpa-aiwork-account/v1",
  "type": "aiwork",
  "site": "aiwork-cn",
  "product_distribution": "external",
  "uid": "df0c7040-0346-11f2-8751-d738109cec04",
  "display_name": "masked_or_nick",
  "email": "u***@example.com",
  "phone": "130******89",
  "base_url": "https://aiwork.dtagi.cn",
  "web_url": "https://aiwork.dtagi.cn",
  "router_base_url": "https://aiwork-api.dtagi.cn/v1",
  "auth": {
    "client_id": "<redacted>",
    "access_token": "<redacted>",
    "refresh_token": "<redacted>",
    "expires_in": 7200,
    "expires_at": "2026-12-30T12:00:00Z",
    "router_api_key": "<redacted>"
  },
  "desktop_bundle": {
    "active_login": {
      "owner_distribution": "...",
      "auth_environment": "...",
      "login_revision": "...",
      "endpoint_manifest_epoch": "...",
      "login_env": "...",
      "deployment_binding": "..."
    },
    "login_provenance": {
      "provider": "dtcoder_gateway",
      "credential_ref_id": "AGENTIX_IDENTITY_PROOF_DTCODER_GATEWAY_<uuid>",
      "credential_fingerprint": "..."
    },
    "identity_proof_secret": "<redacted>",
    "auth_json": { "entries": [] }
  },
  "meta": {
    "note": "",
    "priority": 1,
    "disabled": false,
    "exported_at": "2026-12-30T09:00:00Z"
  }
}
```

- **唯一身份 ID**：`id = "aiwork-" + sha256(json([site, uid]))[:16]`，严格隔离国内/海外账号。
- **文件名**：`<sanitized_label>-<id_hash_16>.json`，必须通过 `filepath.IsLocal()` 校验。**更新已有账号时必须沿用宿主既有 auth 文件名**（`saveCredentialToHost` 先通过 `host.auth.list`/`auth.load` 按 `cred.ID()` 找到 `entry.Name` 作为 `preferredName`，找不到才回退 `cred.FileName()`），否则宿主按路径 `upsert` 会留下重复旧条目。
- **账号身份提示（v0.3.1）**：`display_name` 取 `user/me` 的 `nickname`，`email` 取 `email`，新增 `phone` 保存 `/api/v1/user/me` 返回的**已脱敏**手机号（如 `186******99`，`MaskPhone` 再做一次兜底脱敏，含 `*` 原样保留）。三者任一非空即可在面板区分账号；写入入口为设备码登录（`login.go`）、本机捕获（`capture_local.go`）、导入合并（`transfer.go`）与刷新回填（`profile.go`，见 §3.2 第 5 条）。所有管理端输出（`/dashboard`、`/usage`、`/models`、`/renew`、`/capture-local`、transfer 预览）均只返回 `MaskPhone(cred.Phone)` / `MaskEmail(cred.Email)`。
- **非破坏合并（`mergeImportedCredential`）**：保留 CPA 侧已有文件名、`note`、`priority`、`disabled`、`proxy_url`；仅在导入包提供非空字段时覆盖 `refresh_token`、`router_api_key`、`desktop_bundle`。
- **安全约束**：所有 `transfer/export`、管理端查询与控制台响应均强制 `Cache-Control: no-store`；错误消息和日志禁止输出 token / `router_api_key` / `identity_proof_secret`。

### 3.2 登录态维持与刷新（`refresh.go`）

1. **刷新触发**：
   - `NextRefreshAfter = expires_at - 5m`（`refreshLead = 5 * time.Minute`）。
   - 若上游返回 `401`（网关调用）且允许重试，先尝试刷新一次再重放（最多 1 次）。
2. **刷新协议**：
   - **Step 1**：`POST {base_url}/api/v1/token/refresh`（2026-12-30 实测更正：旧版写的 `/api/oauth/token` 不是真刷新接口，发真 token 也会被拒）
     - `Content-Type: application/json`，`Accept: application/json`
     - Body：`{"refreshToken":"..."}`（**camelCase**；实测发 `snake_case` 的 `refresh_token` 会被判 `REFRESH_TOKEN_REQUIRED`）
     - 成功响应：`{"success":true,"data":{"accessToken":"...","refreshToken":"...","expiresIn":7200},...}`；失败 `{"success":false,"data":null,"code":401,"errorCode":"REFRESH_TOKEN_INVALID","errorMessage":"Invalid refresh token"}`（`REFRESH_TOKEN_EXPIRED` 同理 → `reauth_required`）
     - 该路径与桌面端 daemon 自身刷新逻辑一致（`crates/daemon/src/external_auth_refresh.rs`，`RefreshResponse{accessToken,refreshToken,expiresIn}`）。
     - **刷新后回写桌面端**：服务端会返回新的 `refreshToken`（旋转）。插件刷新成功后把新三元组写回本机桌面端状态（`~/.agentix{,-global}`：更新 config 引用的 `.env` 变量及已存在的旧别名，并 bump `.config-reload-generation.json` 触发桌面端热重载；`config.json` 为内联字面量风格时原地改写）。仅当桌面目录存在、站点一致、`diagnostics.identity.user_id == cred.UID`（桌面当前登录的就是该账号）且无 pending switch journal 时才写；任何不匹配都跳过并记录到 `GET /status.desktop_token_sync`。已知局限：桌面端自己刷新（日志显示 daemon 约每 30 分钟刷新一次并自行写盘）后，网关侧凭据可能滞后，刷新前"优先吸收桌面端最新令牌"仍是后续项。
   - **Step 2**：若 `router_api_key` 缺失或上游返回鉴权失效，则调用 `aiwork.router_auth.exchange_url` 重新交换 `router_api_key`。
     - 请求：`POST {exchange_url}`（CN 实测 `https://aiwork.dtagi.cn/api/v1/router/apikey/exchange`），`Authorization: Bearer <access_token>`，`Accept: application/json`；服务端忽略请求体（固定发送 `{}`）。
     - 成功响应（`200`）：`{"success":true,"data":{"sk":"<router_api_key>","status":"ACTIVE","routerBaseUrl":"https://aiwork-api.dtagi.cn","availableModels":[...],"models":[{"name","multiplier","costTag"}],...},"code":null,"errorCode":null,"errorMessage":null,"traceId":"..."}`。
       - **API Key 字段路径为 `data.sk`**（不是 `api_key`）。
       - `data.routerBaseUrl` 是不带 `/v1` 的 service root；插件补齐 `/v1` 并在通过 4 域名白名单后更新凭证的 `RouterBaseURL`，否则忽略并保留原值。
     - **幂等**：重复换取返回账号当前 active key（实测与桌面端 `.env` 中现有 `router_api_key` 完全一致），不会轮换既有 key。
     - 错误：`401` 返回 `{"success":false,"data":null,"code":401,"errorCode":"token_invalid|UNAUTHORIZED","errorMessage":"...","traceId":"..."}` → `reauth_required`；其他非 2xx / `success=false` / 缺 `data.sk` → `key_exchange_failed`（502，`UpstreamCode` 取 `errorCode`）；`exchange_url` 为空或不在白名单 → `409 key_exchange_unverified`。
3. **并发与缓存**：
   - 按 `auth.ID` 分配 `refreshAccount{gate chan struct{}, results map[rotationKey]*tokenRotation}`。
   - 缓存有效期 `refreshResultLifetime = 1 * time.Minute`，键为 `{refresh_token, credential_generation}`。
4. **错误映射**：
   - `401` / `403` / `invalid_grant` / `revoked` → 返回 `401`（标记需重新登录/重新捕获，不再自动盲刷）。
   - `429` → 返回 `429`，保留旧凭证，`NextRefreshAfter = now + 5m`。
   - `408` / `5xx` / 网络错误 → 返回 `502/504`，保留旧凭证，`NextRefreshAfter = now + 5m`。
5. **档案回填（`profile.go`，v0.3.1）**：历史捕获凭据的 `desktop_bundle.identity` 中 `nick_name`/`email` 为 `null`，导致 `display_name`/`email` 为空、面板只能显示 `aiwork-xxxx`。现由 `enrichCredentialProfile` 调用 `user/me` 回填 `display_name`/`email`/`phone`：
   - 触发点：`refreshAccountData`（`GET /dashboard?refresh=1` 与 `GET /usage?refresh=1`）对 `profileMissing`（三字段全空）的账号并发回填；`POST /renew` 在刷新成功后无条件 best-effort 回填。
   - 凭据若 `reauth_required`（401/403）则经 `refreshCredential` 轮换一次（沿用单飞 gate 与 `syncDesktopTokens` 桌面端回写）后用新 token 重试 `user/me`；失败保留原凭据不写盘。
   - 仅覆盖上游返回的非空字段（`applyProfile`）；profile 或 token 任一变化即 `SyncMeta` 并经 `saveCredentialToHostAs` 沿用原 auth 文件名保存。
   - 回填是一次性的：一旦三字段非空，后续刷新不再调用 `user/me`；若三字段全空且上游也返回空（或 token 失效且 refresh 失败，如 2026-12-30 真机的 `aiwork-cb9b527b2b5381ef`），每次 `?refresh=1` 仍会再试一次，仍为空时回退显示 `id`，通常意味着该账号需要重新登录。

### 3.3 网关转发（`executor.go` & `models.go`）

- **协议能力**：`ExecutorModelScope: "oauth"`，`ExecutorInputFormats: ["openai"]`，`ExecutorOutputFormats: ["openai"]`（后续可按需扩展 `claude` / `gemini` 转换层）。
- **上游目标**：`POST {router_base_url}/chat/completions`（CN: `https://aiwork-api.dtagi.cn/v1`，Overseas: `https://aiwork-api.dtagi.ai/v1`）。
- **鉴权头**：`Authorization: Bearer <router_api_key>`。
- **流式转发**：同步返回 SSE 响应头，异步 goroutine 逐块调用 `host.stream.emit`，结束/取消调用 `host.stream.close`。
- **模型注册**：
  - `model.for_auth` 优先调用 `GET {router_base_url}/models`（带 30m 内存缓存 + 失败回退）；兜底使用 `config.json -> aiwork.router_usage.models` 快照。
  - 支持按站点添加前缀（`aw-cn/`、`aw-ai/`）、自定义别名聚合、黑名单过滤。
- **限流与额度保护**：
  - 解析 `429` / `Retry-After` 传回 CPA 作为模型级冷却。
  - 可选 `min_credit_threshold`：当账户 `remaining_credits` 低于阈值时返回模型级 `429`（`credit_below_threshold`，`Retry-After: 60`）。

### 3.4 自动签到与额度查询（`checkin.go` & `scheduler.go`）

已从桌面端二进制确认的两个 ACP Wire 方法（桌面端内部 RPC 名，不等同于公网 HTTP 路径）：
- 签到：`_agentix/v2/dtcoder/activity/signin`（`product_distribution: "external" | "global"`）
- 额度：`_agentix/v2/account/snapshot`（`readOnly: true`，含 `total_credits`、`used_credits`、`remaining_credits`、`awarded_credits`、`estimated_credits`、`ide_quota_status`）

#### 已验证的公网 HTTP 端点（2026-12-30 实测，`checkin_transport = "http"`）
三个端点均位于站点 `AuthBaseURL`（`https://aiwork.dtagi.cn` / `https://aiwork.dtagi.ai`），以账号 OAuth `access_token` 作为 `Authorization: Bearer`，`Accept: application/json`：
- `GET /api/v1/activity/available`：`{"success":true,"data":{"activities":[...]}}`；签到活动 `bizType=SIGNIN_CREDITS`（`status=FULL`），`displayConfig.tui.hasSigned`（或 `gui.hasSigned`）表示今日是否已签；`ALREADY`/已结束活动不作为有效签到活动。
- `POST /api/v1/activity/signin`：请求体 `{}`（服务端按会话解析当前账号的签到活动，无需传 `bizId`）；响应 `{"signSuccess":bool,"signCode":"SUCCESS|ALREADY_SIGNED|...","awardedCredits":n|null,"signMessage":"..."}`；`ALREADY_SIGNED` 视为幂等已签，`signSuccess=true` 为领取成功，其余为确定性失败（限流类 `signCode` 映射 `checkin_rate_limited`）。
- `GET /api/v1/user/usage-summary`：`data.remainingCredits / totalCredits / usedCredits / usedPercent / todayCredits / todayRequests`（`benefit.items[].seatType=sign_in` 为每日签到所得额度），映射为额度快照的 Remaining/Total/Used。
- 错误约定：HTTP 401/403 或响应 `success:false` 且 `errorCode=UNAUTHORIZED|TOKEN_INVALID` → `reauth_required`；HTTP 429 → `rate_limited`（带 `Retry-After`）；5xx/超时 → `upstream_error`（签到路径按 `uncertain` 处理，当日不重试）。

#### 双通道抽象
```go
type CheckinTransport interface {
    Status(ctx context.Context, cred *Credential) (*CheckinStatus, error)
    Claim(ctx context.Context, cred *Credential) (*CheckinResult, error)
    Snapshot(ctx context.Context, cred *Credential) (*QuotaSnapshot, error)
}
```
- **通道 A（MVP 首期）**：本地 ACP 桥接，通过 `aiworkcn.exe` / `aiworkcli.exe` 调用上述两个 `_agentix/v2/*` 方法（类似 `traecli` 模式，零逆向成本立即可用）。
- **通道 B（演进无头化）**：抓包确认 `activity_signin` / `account_snapshot` 背后的 `aiwork.dtagi.{cn,ai}` 公网 HTTP 路径与签名头后，切换为 `host.http.do` 纯 HTTP 实现，彻底脱离桌面端安装。

#### 调度与防误判规则
- **日界线**：固定 `Asia/Shanghai (UTC+8)`。
- **抖动窗口**：`auto_checkin_enabled`（默认 `true`），`auto_checkin_time`（默认 `"09:00"`，宿主机本地时间），窗口 `[anchor - 3h, anchor + 3h]`。
- **排期算法**：窗口内每 `5m` 拉取 `host.auth.list`，启用账号 `crypto/rand` 洗牌后均分剩余窗口为 N 段，取每段中间 50% 随机时刻串行执行，相邻执行间隔 `1s–60s`；错过窗口**不补签**。
- **幂等与容错**：
  - `single-flight` 锁避免手动签到与定时签到并发冲突。
  - 状态预查瞬时失败**不阻断领取**（避免漏签）；`claim` 成功后补查一次 `Snapshot` 获取真实到账积分。
  - **`uncertain submission` 守卫**：`Claim` 遇超时 / 5xx / 断连 / 非法 JSON 时标记为不确定并写入 `handled[auth_id]`（记录 `windowDay` 与 `submissionDay`），**禁止当日自动重试**。
  - 使用 `flexInt64` 兼容数值与数字字符串混杂的业务码/积分字段。
- **状态持久化**：原子写（`0600`）到 `data/cpa-aiwork/scheduler.json`。

### 3.5 桌面端登录态切换事务（`desktop_switch.go`）

仅在需要把 CPA 账号同步回本机桌面端时执行，严格遵循 **5 步崩溃安全事务**：
1. 获取全局 `SWITCH` 互斥锁；校验目标账号 `site` 与目标桌面端一致（禁止 CN/Overseas 混写）。
2. 按完整可执行路径精准停止目标 `AiWorkDesktop.exe` 与对应 `aiworkcn.exe` / `aiworkcli.exe`。
3. 在 `data/cpa-aiwork/switch-journal/<scope_hash>.json`（或 SQLite）写入改前快照（`config.json`、`.env`、`auth.json` 原字节 + SHA-256）。
4. 原子更新：
   - `config.json`：`aiwork.external_auth`、`aiwork.active_login`、`diagnostics.identity`（保持 `${VAR}` 引用风格）。
   - `.env`：定向 upsert 相关 `AGENTIX_CONFIG_*` 与 `AGENTIX_IDENTITY_PROOF_*` 键，**保留用户原有 MCP / 模型等无关变量**。
   - `auth.json` 并递增 `.config-reload-generation.json`。
   - 任一步失败或启动时检测到未提交 Journal → 按快照反向回滚。
5. 拉起对应 `AiWorkDesktop.exe` 并记录 `last_switched_at`。

**实现细节（2026-12-30，T5-1）**
- **站点目录固定**：CN 只写 `~/.agentix`，Overseas 只写 `~/.agentix-global`；切换前校验目录内现有 `config.json` 的 `external_auth.base_url` 与 `auth.json` 的 `distribution`，跨站一律 `409 site_mismatch`（含 bundle 内部 `active_login.owner_distribution` 不一致）。
- **bundle 完整性**：要求 `desktop_bundle` 同时具备有效 `auth_json`（`entries` 非空）、`active_login`、`login_provenance.credential_ref.id`、`identity_proof_secret`、`access_token`、`refresh_token`、`router_api_key`；缺失返回 `409 desktop_bundle_incomplete`，内部 `user_id` 不一致返回 `409 desktop_bundle_mismatch`。
- **config.json 保真**：保留原有 `${VAR}` 引用风格（原为内联字面量的字段继续内联）；变量名沿用 config 现有引用，缺省为 `AGENTIX_CONFIG_DTCODER_EXTERNAL_AUTH_{ACCESS_TOKEN,REFRESH_TOKEN,EXPIRES_AT}`、`AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_CLIENT_ID`、`AGENTIX_CONFIG_MODELS_AIWORK_ROUTER_API_KEY`；`diagnostics.identity` 与 `aiwork.active_login` 来自 bundle；同步 `aiwork.router_auth.{service_base_url,exchange_url}` 与 `models.aiwork-router.{base_url,api_key}`；其余用户配置（`gateway`、`tools`、其他 `models`、`router_usage` 等）原样保留。
- **.env 定向 upsert**：写配置引用的 token/client/router 变量与 `login_provenance.credential_ref.id` 指向的 `AGENTIX_IDENTITY_PROOF_*`；若 `.env` 中已存在旧别名 `AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_{ACCESS_TOKEN,REFRESH_TOKEN,EXPIRES_AT}` 则同步更新；注释、`export` 行、MCP/第三方模型等无关变量逐字节保留，缺失键按排序追加。其它账号的历史 `AGENTIX_IDENTITY_PROOF_*` 键不删除（非破坏）。
- **auth.json / generation**：`auth.json` 原样写入 bundle 字节；`.config-reload-generation.json` 写 `max(previous+1, now_ms)`。
- **Journal**：`data/cpa-aiwork/switch-journal/<sha256(site|state_dir)[:16]>.json`，快照覆盖 `config.json`、`.env`、`auth.json`、`.config-reload-generation.json`（是否存在、原字节 base64、mode、SHA-256）。写入顺序固定 `config.json → .env → auth.json → .config-reload-generation.json`；任一步失败用真实原子写反向恢复全部文件并校验 SHA-256，原本不存在的文件则删除；`pending` Journal 在插件启动（`Reconfigure`）与每次切换前自动回滚，`committed` 仅清理。恢复错误通过 `GET /status` 的 `desktop_switch.recovery_error` 暴露。
- **进程控制（Windows）**：查询 `Win32_Process.ExecutablePath`，仅精确匹配 `site.DesktopExe`（`C:\Program Files\AiWorkCN\AiWorkDesktop.exe` / `AiWorkOverseas\AiWorkDesktop.exe`）与 `%APPDATA%\AiWork{CN,Overseas}\program\bin\aiwork{cn,cli}.exe` 后强制结束；成功后拉起 `site.DesktopExe`（`restart=false` 可跳过；可执行文件缺失只记 warning，不回滚已提交文件）。成功后写 `data/cpa-aiwork/desktop-switch.json`（无密钥）。
- **管理端 API**：`POST /switch-desktop` 请求 `{"auth_id": "...", "dry_run": false, "restart": true, "home_dir"?: "...", "app_data_dir"?: "..."}`（`home_dir`/`app_data_dir` 仅测试/便携场景覆盖），响应只含脱敏摘要（各文件切换前后 SHA-256、upsert 的 env 键名、停止/重启的进程与可执行路径、`reload_generation`、`last_switched_at`、warnings）。

### 3.6 自带浏览器登录（OAuth 设备码流程，`login.go`，v0.2.0）

背景：WorkBuddy 的生态位是“Cockpit Tools 导出的多账号文件 → cpa-workbuddy 导入”，但 Cockpit Tools 不支持 AiWork、桌面端一次也只有一个登录态（切账号即登出重登），因此 cpa-aiwork **自己提供登录**，不依赖桌面端或 Cockpit Tools。

- **协议（2026-12-30 实测，CN / `https://aiwork.dtagi.cn`；Overseas 同路径换 host）**：
  1. `POST {base}/api/v1/auth/device/authorize`，body `{"clientId":"AiWorkGUI"}`（无需鉴权）→
     `200 {"success":true,"data":{"deviceCode":"dc_…","userCode":"FB69-D93F","verificationUri":"https://aiwork.dtagi.cn/account/auth/device?type=AiWorkGUI","verificationUriComplete":"…?user_code=FB69-D93F&type=AiWorkGUI","expiresIn":180,"interval":5}}`
  2. 用户在浏览器打开 `verificationUriComplete`（或输入 `userCode`）完成授权；`POST {base}/api/v1/auth/device/token`，body `{"deviceCode":"dc_…"}` 轮询：
     未授权 `200 {"success":true,"data":{"accessToken":null,"refreshToken":null,"expiresIn":0}}`；授权后 `data.{accessToken,refreshToken,expiresIn}`；过期/无效 `errorCode`（含 expired/invalid/denied 等）或 400/401/403/410 → 流程终止。
  3. `POST {base}/api/v1/auth/device/cancel`，body `{"deviceCode":"dc_…"}` 取消（best-effort）。
  4. `GET {base}/api/v1/user/me`（`Authorization: Bearer <accessToken>`）→ `data.{accountId,accountType,phone,nickname,email,status}`；`accountId` 即凭据 `uid`，`nickname`/`email`/`phone` 写入凭据的 `display_name`/`email`/`phone`（`phone` v0.3.1 起写入，取值本身已脱敏如 `130******89`）。
  5. `POST {base}/api/v1/router/apikey/exchange`（复用 §3.2 Step 2）换 router key。
- **实现**：`Service` 内存保存最多 5 个 pending flow（`flow_id` 随机 16 字节 hex，`deviceCode` 不出插件）；同一 flow 用 gate 串行化轮询，完成/过期/取消后立即移除；`granted`/`identity` 在 flow 内缓存，user/me 或 `host.auth.save` 失败时下次轮询复用已换得 token，不强制用户重新授权；本地到期（`expiresIn`，上限 900s）后自动取消并返回 `status:"expired"`。
- **登录后 token 校验与入池确认（v0.3.0）**：拿到 `accessToken`/`refreshToken` 后不直接宣告成功，而是依次完成：
  1. **身份验证**：`GET /api/v1/user/me` 成功，取其 `accountId` 作为 `uid`（失败则本次 poll 报错并保留 flow，下次重试）。
  2. **Router Key 可用性验证**：`POST /api/v1/router/apikey/exchange` 换 key 后调用 `GET {router_base}/v1/models`（`verifyLoginRouterKey` → `fetchRouterModels`），校验返回的模型列表非空；失败时重换一次 key 再试。通过后写入 `cred.ModelSnapshot` 并 `cacheModelList`，同时用 `transportFor().Snapshot` 预热额度快照。
  3. **保存凭据**：`host.auth.save`（同站点同 uid 走 `mergeImportedCredential`）。
  4. **入池可见性确认**：`confirmCredentialPooled` 最多 3 次、间隔 120ms 轮询 `host.auth.list`，按 `entry.ID` / `cred.ID()` 匹配；若宿主池中不可见，返回 `502 pool_admission_failed`，但保留 `flow.granted`，下次 `/login/poll` 直接复用已换得 token 重试入池，不必重新扫码授权。
  - `/login/poll` 完成响应新增字段：`verified`（user/me 通过）、`router_key_ok`、`pooled`（已入池）、`model_count`、`quota`、`quota_summary`；面板登录结果框按这些字段显示“身份已验证 / Router Key 可用 / 已入池 / 模型 N 个 / 额度 / 令牌至”徽章，并展示 `warnings`。
- **安全**：全部请求经 `host.http.do`（4 域名白名单 + 拒绝 3xx）；海外站返回的站内相对链接（`/auth/device?...`）先按站点 `WebURL` 补全为绝对地址，再要求 `verificationUri*` 与站点 `AuthBaseURL` 同 origin，否则 `502 untrusted_login_url`。**授权页路径纠正（v0.3.2）**：海外站 `authorize` 返回的相对路径缺少 `/account` 前缀，补全后得到的 `https://aiwork.dtagi.ai/auth/device?...` 会被后端当作需鉴权接口拒绝（`401 UNAUTHORIZED`，`data.loginUrl` 指向 `/account`），真实页面与 CN 一致为 `/account/auth/device?...`；`canonicalVerificationURL` 将路径 `/auth/device`（相对或绝对形式）统一改写为 `/account/auth/device`，查询串原样保留；响应 `Cache-Control: no-store`；错误与日志不输出 token/deviceCode。
- **账号合并**：新账号直接生成 `cpa-aiwork-account/v1`（无 `desktop_bundle`，因此不能 `switch-desktop`）；同站点同 uid 再次登录走 `mergeImportedCredential`，保留 `desktop_bundle`/`note`/`priority`/`disabled`/`proxy_url`，只更新 token/名称/router key（响应 `account.updated=true`）。router key 交换失败不丢弃登录，凭据照常保存并在 `warnings` 提示，下次 `/renew` 自动补换。
- **管理端 API**：`POST /login/start {"site":"aiwork-cn"|"aiwork-overseas"}` → `{flow_id,user_code,verification_uri,verification_uri_complete,expires_at,interval_seconds,status}`；`POST /login/poll {"flow_id"}` → `{status:"pending"|"completed"|"expired", account?, warnings?}`；`POST /login/cancel {"flow_id"}` → `{status:"cancelled"}`。CPA 通用 `auth.login.*` 仍返回 `501`（其契约无法展示设备码，指向面板路由）。
- **面板**：v0.3.0 起为 WorkBuddy 风格三 Tab 控制台（见 §4.2）；“登录”主按钮打开登录弹窗，选择站点后展示授权链接/用户码并自动按 `interval_seconds` 轮询，完成后在结果框显示身份/路由密钥/入池/模型/额度徽章并刷新账号列表；“取消登录”调用 `/login/cancel`。可反复点击逐个添加多个账号，弹窗内另提供“从本机客户端捕获”入口。

---

## 4. 插件配置与管理端 API

### 4.1 插件配置（`plugins.configs.cpa-aiwork`）

| 配置项 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `cn_model_prefix` | bool | `true` | 国内版模型加 `aw-cn/` 前缀 |
| `intl_model_prefix` | bool | `true` | 海外版模型加 `aw-ai/` 前缀 |
| `exclude_auto_models` | bool | `false` | 是否隐藏 `automodel` / `auto-high` |
| `auto_checkin_enabled` | bool | `true` | 是否启用每日自动签到 |
| `auto_checkin_time` | string | `"09:00"` | 每日签到锚点（`Asia/Shanghai (UTC+8)`，实现已偏离此前的“宿主机本地”口径，理由见 §5.3） |
| `checkin_transport` | string | `"http"` | `"http"`（公网 API，已实测，默认）\| `"acp"`（本地 CLI 桥，未验证 → 501） |
| `min_credit_threshold` | float | `0` | 低于该积分阈值时触发模型级 429 保护（0=关闭） |
| `quota_guard_ttl_seconds` | int | `300` | 额度缓存 TTL（`10`–`86400`） |
| `max_concurrency` | int | `3` | 单账号最大并发请求数（`1`–`100`） |

### 4.2 管理端路由与 UI

- **控制台页面**：`GET /v0/resource/plugins/cpa-aiwork/panel`（v0.3.0 起为复刻 `cpa-workbuddy` 布局与交互的 WorkBuddy 风格三 Tab 面板：`概览与凭证` / `用量与积分统计` / `模型与调度配置`；顶栏含登录、刷新、自动调度状态、密钥、脱敏、主题切换；样式表直接取自 `cpa-workbuddy/internal/workbuddy/assets/panel.html` 的 `<style>` 块，模板源保留在 `out/panel_template.html`）
- **管理端 API**（挂载在 `/v0/management/plugins/cpa-aiwork/`，受 CPA Management Key 鉴权；共 17 条路由）：
  - `GET /status`：插件版本、运行态、调度器状态、`desktop_switch`/`desktop_token_sync` 视图
  - `GET /dashboard[?refresh=1]`：账号列表（脱敏，含 `display_name`/`email`/`phone`（`phone` v0.3.1）、`quota`/`quota_summary`/`checkin`/`daily_status`/`model_count`/`model_snapshot`）、调度器视图、配置字段、桌面端开关；`refresh=1` 会顺带回填缺失的账号资料（见 §3.2 第 5 条）
  - `GET /usage[?refresh=1]`：用量与积分统计（`overview` 总账号/活跃/按站点、总/已用/剩余积分、使用率、今日签到 done/pending/failed/uncertain、去重模型数；`sites[]` 分站点汇总；`accounts[]` 分账号额度（含 `display_name`/`email`/`phone`）；`checkin{day,done,failed,uncertain,pending,total,records[]}`（记录含 `display_name`/`email`/`phone`）；`models{unique,cn,overseas,accounts[],unique_models[]}`（分账号含 `display_name`/`email`/`phone`））
  - `POST /capture-local`：从 `~/.agentix` / `~/.agentix-global` 一键捕获当前账号（支持 `{ "site": "aiwork-cn" | "aiwork-overseas", "dry_run"?: bool }`）
  - `POST /credits`：手动刷新单账号/全量额度快照，返回逐账号 `results[{id,ok,code?,message?,snapshot?,summary?}]`
  - `POST /checkin`：手动触发单账号/按站点签到，返回 `{day, results[{id, record|result:"already_handled_today"}]}`
  - `GET /models[?auth_id=]`：不带 `auth_id` 返回当前暴露的模型列表与前缀/别名；带 `auth_id` 返回该账号的模型明细（`{accounts:[{id,site,display_name,email,phone,prefix,models,count} | {error}]}`，未知 id 返回 `404 auth_not_found`）
  - `POST /renew`：手动触发单账号/全量 token 刷新（可选 `force_key_exchange`）；刷新成功后 best-effort 回填账号资料，响应含 `display_name`/`email`/`phone`
  - `GET|PUT /settings`：读写插件配置（`PUT` 为 JSON patch，未提交字段保持原值；落盘 `data/cpa-aiwork/config.json`）
  - `POST /transfer/preview`、`POST /transfer/export`、`POST /transfer/import`：JSON 导入导出三件套；`import` 支持 `{payload, indexes}` 按预览序号选择性导入（兼容旧的整包导入）；`export` 支持 `auth_ids` 或 `auth_indexes` 与 `include_desktop_bundle`
  - `POST /switch-desktop`：触发桌面端登录态切换（带事务与回滚）
  - `POST /login/start`、`POST /login/poll`、`POST /login/cancel`：自带浏览器登录（OAuth 设备码流程，见 §3.6）
- **面板功能对应**：
  - `概览与凭证`：顶部统计条（剩余总积分大数字 + 剩余/已用比例条、凭证池状态与异常数、今日签到完成/待签、下次自动调度时间与窗口）；站点分段筛选（全部 / CN / Overseas）、搜索、卡片/列表视图切换、全选、批量导出/导入、刷新全部；账号卡片显示状态徽章、剩余积分条、今日签到徽章与操作按钮（模型 / 刷新 / 签到 / 续期 / 切到桌面端）。**账号主标题按 `display_name → email → phone → id` 回退**；主标题之外若还有邮箱/手机号提示，则在同一行以 `邮箱 xxx` / `手机 xxx` 补充（`accountIdentityHints`/`appendIdentityHints`，受脱敏开关控制）；搜索同时匹配 `display_name`/`email`/`phone`/`id`。
  - `用量与积分统计`：四张表——站点汇总、账号额度明细、今日签到记录、模型去重与分账号模型清单（账号列同规则回退显示 `display_name → email → phone → id`）。
  - `模型与调度配置`：01 模型前缀路由（含误关双侧前缀警示条）、02 每日自动签到调度（锚点 + 窗口可视化标尺 + 通道）、03 额度保护与并发（自定义阈值/TTL/并发数实时预览）、04 本机客户端捕获与桌面端同步状态。

---

## 5. 安全、风控与未决项

### 5.1 安全红线
- 仅允许白名单域名出网（`aiwork.dtagi.cn`、`aiwork.dtagi.ai`、`aiwork-api.dtagi.cn`、`aiwork-api.dtagi.ai`），禁止跨站重定向携带凭证。
- 所有状态文件（`config.json`、`scheduler.json`、state key、switch journal）权限 `0600` 原子写。
- 所有报错、日志、预览接口必须对 `access_token`、`refresh_token`、`router_api_key`、`identity_proof_secret` 做脱敏。

### 5.2 待确认 / 实施前需验证项
1. **HTTP 直连签到端点**：已于 2026-12-30 实测完成（`GET /api/v1/activity/available`、`POST /api/v1/activity/signin`、`GET /api/v1/user/usage-summary`，见 §3.4），`CheckinTransport B`（http）已启用并设为默认；CN/INTL 路径相同，`Authorization: Bearer <access_token>` 即可，无需额外签名头或设备 UA。海外站点的 access_token 过期时返回 `401 token_invalid`，需先刷新（`auth.refresh`）。
2. **`exchange_url` 参数格式**：已于 2026-12-30 实测完成（见 §3.2 Step 2）：`POST {exchange_url}` + `Authorization: Bearer <access_token>`，服务端忽略请求体；成功响应 `data.sk` 即 `router_api_key`，`data.routerBaseUrl` 为不带 `/v1` 的 service root；接口幂等返回当前 active key。CN 全链路实测（`success=true` 且 `data.sk` 与本机 `.env` 的 router key 哈希一致；伪造/缺失令牌返回 `401 UNAUTHORIZED`）；Overseas 同一路径，当前因 access_token 过期返回 `401 UNAUTHORIZED`，刷新后应一致（待隔离账号联调）。
3. **多账号同时使用 ACP 签到**：通道 A（本地 ACP）默认仅对当前桌面端已登录账号生效；多账号池化无头签到依赖通道 B（纯 HTTP）。

### 5.3 实施期确认的偏差
1. **`auto_checkin_time` 时区**：实现统一按 `Asia/Shanghai (UTC+8)` 解释锚点，与切日口径保持同一时钟；否则宿主机不在 UTC+8 时会把签到排到错误的业务日。
2. **插件挂载前缀**：`plugins.configs.cpa-aiwork` 与 `/v0/{management,resource}/plugins/cpa-aiwork/*` 使用插件 ID `cpa-aiwork`；认证/模型/执行器的 provider 标识仍为 `aiwork`（`auth.identifier`、`executor.identifier` 返回 `aiwork`）。
3. **未验证契约的诚实失败**：`checkin_transport=acp`（本地 CLI 桥）、`auth.login.*`（CPA 通用 OAuth 契约无法展示设备码，登录由面板 `/login/*` 路由承担）在未完成对应任务前返回 `501`；`exchange_url` 缺失或不在白名单时返回 `409 key_exchange_unverified`（响应字段已验证，见 §3.2/§5.2）。不伪造成功、不写入残缺状态。
4. **签到通道默认值与实现路径（T0-2 后）**：`checkin_transport` 默认改为 `http`；`httpCheckinTransport` 通过 CPA 宿主 `host.http.do` 调用站点公网 API（受 4 域名白名单与拒绝重定向约束）。桌面端内部的 `_agentix/v2/...` ACP Wire 方法在 ACP stdio 适配器上返回 `-32601 Method not found`，网关 WS 也不路由这些方法，因此 ACP 通道保持 501 未验证状态。
5. **桌面端切换（T5-1 后）**：`switch-desktop` 已实现 5 步事务；`capture_local` 修复了真实桌面 `login_provenance.credential_ref` 为 `{source,id,kind}` 对象时的密钥变量解析（此前仅支持字符串形式，导致真实环境下 `identity_proof_secret` 捕获为空）。切换不会删除其它账号遗留的 `AGENTIX_IDENTITY_PROOF_*` 键。真机“切换后打开桌面端直接对话”的手动验收（AC3）尚未在运行中的桌面端上执行。
6. **控制台面板的密钥与失败可见性（2026-12-30）**：宿主 `/v0/resource/plugins/<id>/panel` 资源路由**免鉴权**（用于 iframe 载入 HTML），而 `/v0/management/plugins/cpa-aiwork/*` 需要 Management Key；CPA 管理端把面板放进 iframe 时**不会**把密钥传进来（`management.html` 仅拼 `apiBase + menu.path`，且密钥在 localStorage 中加密保存，面板无法读取）。因此面板要求用户手动填入 **CPA Management Key**（`config.toml` 的 `management-secret-key` / `config.yaml` 的 `management.secret-key`）并点“保存密钥”（存 `localStorage.cpa_aiwork_key`，输入框回车等效）。此前无密钥时 `/status` 返回 403，JS 只在页面底部“输出”写错误，状态区永久停在“加载中…/未加载”，看起来像卡死；现已改为：状态区红字显示 `加载失败：<原因>`，账号表提示“未授权：请在右上角填入 CPA Management Key…”，并自动聚焦密钥框。另注意宿主管理端对同一 IP 有**连续 5 次失败即封禁 30 分钟**的保护（`management/handler.go` `maxFailures=5, banDuration=30m`），未带密钥的轮询也会计入，封禁期间管理接口返回 `403 IP banned due to too many failed attempts. Try again in …`（代理 `/v1/*` 不受影响，重启核心可清零计数）。
7. **多账号来源（2026-12-30，v0.2.0）**：不采用“Cockpit Tools 导出”路线（该工具不识别 AiWork），也不要求用户在桌面端反复登出重登；改为插件内置 **OAuth 设备码登录**（§3.6），面板可逐个登录多个账号。桌面端 `capture-local` 与 `switch-desktop` 仍保留，用于本机桌面账号的抓取与一键切换。注意：通过 `/login/start` 新建的账号没有 `desktop_bundle`（桌面端未登录过该账号），不能 `switch-desktop`，但可正常用于网关转发、额度与签到；`/login` 同 uid 重登会更新已有凭据而不覆盖其桌面态。另观察：桌面端切换账号后，旧账号的 `refresh_token` 并不会立刻失效（2026-12-30 实测两个 CN 账号在切号后均可刷新成功），因此“多账号池化 + 新登录”可共存。
8. **面板布局对齐 `cpa-workbuddy` 与登录后校验（2026-12-30，v0.3.0）**：控制面板整体改为复刻 `cpa-workbuddy` 的三 Tab 结构（概览与凭证 / 用量与积分统计 / 模型与调度配置）并复用其 `<style>` 块（原样提取，无外部 URL）；AiWork 专属扩展（登录弹窗、模型明细弹窗、导入预览、配置 04 段）以附加 CSS 叠加。与 WorkBuddy 的差异：WorkBuddy 的“站点”是第三方供应商分组，AiWork 仅两个官方站点（`aiwork-cn` / `aiwork-overseas`）；WorkBuddy 的密钥取自 URL `key` 或加密的 `cli-proxy-auth`，AiWork 面板回退为“密钥弹窗手动填写 + localStorage/sessionStorage 记忆”（宿主 iframe 不传密钥，见第 6 条）。另注意 `/dashboard` 的 `display_name`/`email` 目前可能为空（后端尚未派生显示名），面板回退显示 `uid`/`id`（v0.3.1 已补齐，见第 9 条）。
9. **账号显示名与联系方式回填（2026-12-30，v0.3.1）**：v0.3.0 面板账号卡片/列表/用量表只显示 `aiwork-xxxx` 或 UID，用户无法分辨账号。原因有二：历史捕获凭据的 `desktop_bundle.identity.nick_name`/`email` 为 `null` 导致 `display_name`/`email` 为空；登录路径此前未保存 `/user/me` 返回的 `phone`。修复：全链路新增 `phone` 字段（登录/捕获/导入/`/dashboard`/`/usage`/`/models`/`/renew`/`/capture-local`，统一 `MaskPhone` 脱敏）；`refreshAccountData` 对资料全空的账号调用 `user/me` 回填（token 失效时先轮换一次），`/renew` 后 best-effort 回填；更新已有账号沿用宿主 auth 文件名避免重复条目；前端主标题按 `display_name → email → phone → id` 回退并附加 `邮箱`/`手机` 提示。真机验证（2026-12-30）：5 个账号中 3 个回填成功（`Ma Wanping` / `AiWork6089` + `130******89` / `tokenslim`，另有既有 `AiWork8499`），`aiwork-cb9b527b2b5381ef` 因 access_token 与 refresh 均失效仍显示 `id`（需重新登录）；文件名全部保持不变，无重复条目。
10. **海外站设备码授权页路径（2026-12-30 实测，v0.3.2）**：海外站 `POST /api/v1/auth/device/authorize` 返回的相对链接是 `/auth/device?user_code=...&type=AiWorkGUI`，直接补全为 `https://aiwork.dtagi.ai/auth/device?...` 会命中后端的鉴权拦截并返回 `401 {"success":false,"data":{"loginUrl":"https://aiwork.dtagi.ai/account"},"errorCode":"UNAUTHORIZED"}`（用户浏览器打开即看到这段 JSON）。实测同一 URL 的 `/account/auth/device?...` 返回 HTML 200（SPA 页面），与 CN 返回的绝对地址 `/account/auth/device?...` 一致；因此 v0.3.2 在 `resolveLoginURL` 后增加 `canonicalVerificationURL`，把路径为 `/auth/device` 的链接（相对补全后或上游直接给绝对地址）统一改写为 `/account/auth/device`，query 不变。`/api/v1/auth/device/token`、`/api/v1/user/me`、`/api/v1/router/apikey/exchange` 海外与 CN 路径一致（已用无效凭据对比验证）。
11. **海外站无签到功能（2026-12-30 实测，v0.3.3）**：海外部署没有每日签到活动——`GET /api/v1/activity/available` 直接返回 `HTTP 500 {"errorCode":"INTERNAL_ERROR"}`（CN 返回活动列表）。因此 `Site` 增加 `CheckinSupported`（CN=true / Overseas=false）：调度器不为其分配/提交签到；HTTP 通道的 `Status`/`Claim` 对不支持站点短路返回 `409 checkin_unsupported`（文案"海外站点暂无签到功能"），不发任何上游请求；`daily_status` 用合成 `unsupported` 结果覆盖持久化的旧探测/领取记录，面板徽章显示"无签到"并隐藏签到按钮；`/dashboard`、`/usage` 的账号视图带 `checkin_supported` 字段，`/usage` 聚合拆出 `today_unsupported`、`checkin.unsupported`，`checkin.total` 仅统计支持站点账号；`POST /checkin` 对不支持账号返回 `result:"unsupported"` 且不落 Handled 记录。
12. **过期凭据的签到语义（2026-12-31 实测，v0.3.4）**：`access_token` 已过期的账号（`expired:true`）不可能完成当日签到，因此：调度器不为过期凭据分配计划槽位也不提交领取（避免无意义请求与噪音失败）；`submitCheckin`/`POST /checkin` 对过期凭据快速失败，返回 `result:"failed"`、文案"访问令牌已过期，请先续期或重新登录后再签到"（不落 Handled 记录，续期后当天仍可再签）；面板 `daily_status`：过期且今日无已完成记录 → `failed`（"访问令牌已过期，无法签到；请续期或重新登录"），过期但今日确已签成功（done/already 记录保留事实）→ 保留原结果并在消息前加"令牌已过期；"；前端"待签"计数排除过期账号。测试凭据 `testCredential` 的过期时间改为未来（2027-01-31），新增 `TestSchedulerSkipsExpiredCredentials`、`TestSubmitCheckinExpiredTokenFailsFast`、`TestExpiredAccountDailyStatus`。
13. **凭证 metadata 携带令牌与主动刷新调度（2026-12-31 实测，v0.3.5）**：宿主凭证管理页把 aiwork 凭证一律显示为"可用"、`存在问题` 筛选匹配不到过期账号，且过期 token 长期无人轮换。根因在插件侧：`auth.parse`/`auth.refresh` 返回的 `AuthData.Metadata` 只含 `site/uid/display_name/email/phone/expires_at/credential_id`，没有 `access_token`——核心 `AccessTokenExpirationTime()` 在 metadata 缺 access_token 时直接返回 `ok=false`，`isPersistentAuthFailure`（含"access token 已过期即持久失败"分支）永远不会命中；同时插件 provider 没有注册刷新 lead、metadata 也没有 `refresh_interval_seconds`，`NextTokenRefresh` 返回零值，conductor 从不调度刷新（cpa-workbuddy 因把整个凭证 JSON 摊平进 metadata 且设了 `refresh_interval_seconds=300` 而无此问题）。v0.3.5 修复：metadata 增加 `access_token`、`refresh_token`、`refresh_interval_seconds`（`ExpiresIn>2*lead` 时取 `ExpiresIn-300s`，否则回退 300s，见 `refreshIntervalSeconds`）。效果：过期凭证会被核心标记 `status=error/unavailable` 并进入"存在问题"筛选与"需要重新登录"横幅；conductor 按 interval 通过插件 `auth.refresh` 主动轮换 token（到期前 5 分钟），refresh grant 失效时自然落入 `unauthorized (refresh token invalid)` 的需重登状态。真机验证（2026-12-31）：`POST /v0/management/auth-files/refresh?all=true` 后 7 个 aiwork 凭证全部刷新成功、`expires_at` 统一轮换到 +2h；元数据更新无需重启核心（强制刷新路径会应用插件返回的新 metadata）。注意：metadata 携带令牌与 cpa-workbuddy 同一契约，核心管理接口不整体下发 metadata，无泄露面。
14. **桌面端登录态合成（2026-12-31 实测，v0.3.7）**：设备码登录创建的账号（8499、nuoya136）凭证里没有 `desktop_bundle`，桌面端切换按钮被隐藏且 `switch-desktop` 报 `desktop_bundle_incomplete`。实测本机桌面端真实状态发现：`auth.json` 的 entries 条目不含任何令牌（只有 user_id/distribution/auth_env/provider/channel/version/base_url/expires_at 登记字段），真实令牌在 `.env` 的固定约定键名 `AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_*` + `AGENTIX_CONFIG_MODELS_AIWORK_ROUTER_API_KEY` 里，全部可从凭证直接获得；且当前桌面版本 `config.json` 的 `active_login` 与 `login_provenance` 本来就是空对象。v0.3.7 实现"合成登录态"：`synthesizeDesktopBundle` 在凭证无 bundle 时现场构造（条目模板克隆自本机现有 auth.json，替换 user_id/distribution/auth_env/provider/channel/base_url/expires_at；identity 由凭证字段合成并保留 config.json 既有 diagnostics 键如 account_isolation_configured；残留的旧 active_login 删除；identity_proof_secret 无法伪造、直接省略），响应带 `bundle_source: "synthetic"`；停止桌面端后重新合成（吸收退出时 flush 的最新 auth.json 模板）。同时放宽 `validateDesktopBundle`：active_login/login_provenance/identity_proof_secret 改为可选（对齐新版桌面端行为），但**已捕获但校验失败（站点/uid 不匹配、auth_json 缺失）仍然硬报错**要求重新捕获。前端"桌面端"按钮对所有账号渲染（无 bundle 时标题注明由凭据令牌合成）。事务 journal/回滚机制不变。真机 dry-run（8499）验证：bundle_source=synthetic、模板克隆成功、四文件变更计划正确且未触碰进程。
15. **多写入方令牌互踢收敛：刷新前吸收 + 401 回捞（2026-12-31，v0.3.10）**：AiWork 登录被多个本地持有者共享（桌面端客户端、插件；Cockpit Tools 预留——实测其源码无任何 AiWork 代码，当前不能持有/刷新 AiWork token），服务器一次性轮换 refresh_token，谁后刷谁持有唯一活对。v0.3.9 前只做了"插件刷→回写桌面端"单向；反向（桌面端先刷→插件拿死 RT 必 401 被判 reauth_required）缺失。v0.3.10 在 `refreshCredential` 内双向收敛：**Phase A 吸收**——网络刷新前读注册的 token sources（`token_sources.go`：`tokenSource` 接口 + `desktopTokenSource` 读桌面端活动登录的 config.json `${VAR}`/inline 令牌对，Cockpit Tools 未来在此注册；站点+账号必须匹配、switch journal pending 时跳过），候选 RT 不同且 `expires_at` **严格更新**才采纳（later expiry = later rotation 的新旧判据；旧对绝不吸收，防"我方刷赢但回写失败"场景误杀健康凭据）——吸收对的 access_token 仍新鲜（exp > now+5min）则直接采纳零网络调用，已过期则改用新 RT 走网络刷新；**Phase B 回捞**——401 时重读 sources 一次，拿到真正不同的 token 就重试一次再判 reauth_required（覆盖两端同 RT 同时刷新的竞态窗口）；`finalizeRotation` 抽出统一收尾（router key 兑换/回写/缓存），吸收路径同样回写保持各持有者一致。共用校验抽为 `readDesktopAuthSnapshot`（config.json/.env 校验、站点+账号匹配、journal 守卫）。新增 5 个专项测试，refresh 测试全部 `desktopHomeOverride=t.TempDir()` 隔离真机。
16. **会话来源标记：多并发会话证实，独立会话优先、共享收敛兜底（2026-12-31 受控实验 + v0.3.11）**：用 8499 做判定实验——面板 device-code 二次授权后，用登录前快照的旧 RT 调 `/api/v1/token/refresh` 仍返回 **HTTP 200**，证明 **AiWork 服务端允许同账号多并发会话，新登录不吊销旧会话 RT**（AT 也不被踢）。因此"多端共享同一对令牌互踢"并非服务端强制，而是采集方式的产物；根治 = 各端独立会话，收敛收敛层留给共享对。凭证新增三态 `desktop_shared *bool`（nil=历史遗留=共享，向后兼容）：面板 `login/start` 创建插件自有会话标 `false`（刷新跳过吸收/回捞/回写——推给桌面端会劫持其活跃登录）；`capture-local` 与 `switch-desktop` 标 `true`（v0.3.10 收敛保持）；`mergeImportedCredential` 跟随来源、标记跨刷新保留；刷新门控统一走 `cred.SharesLoginWithDesktop()`。面板账号卡片显示会话模式徽标。真机：热重载后 7/8 active，`AiWork9146` 的 error（refresh token invalid）为桌面端内部轮换未 flush `.env` 的共享遗留噪音，重启桌面端后可被吸收捞回。实验中曾误把 `.env` 会话当作 8499——注意 `.env` 属于桌面端**当前登录**账号，实验前必须先核对会话归属（`/api/v1/user/me`）。

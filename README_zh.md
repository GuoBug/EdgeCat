# EdgeCat: 本地优先 (Local-First) AI 推理治理网关

<p align="center">
  <a href="README.md">English</a> •
  <b>中文</b>
</p>

[![Go Version](https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat&logo=go)](https://go.dev/)
[![CGO_ENABLED](https://img.shields.io/badge/CGO_ENABLED-0-success?style=flat)]()
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Architecture](https://img.shields.io/badge/Architecture-Local--First_Dual--Track-orange)]()

> **EdgeCat** 是一个轻量级、确定性、本地优先的 AI 推理治理网关，使用 Go 1.26+ 编写并实现 `CGO_ENABLED=0` 纯静态编译。  
> 专为解决边缘/本地模型（如 Ollama、vLLM、llama.cpp）与云端保底端点之间的流式治理、敏感信息过滤、冷启动超时熔断及审计入库而构建。

---

## 核心痛点与工程解法

在传统的 AI 应用架构中，将请求直接打到本地推理端点往往面临四大工程痛点：
1. **GPU 负载与假死难以从 OS 内存判断**：本地模型排队卡死时，下游客户端无限挂起；
2. **跨 Chunk 的 PII 还原丢失**：流式 SSE 返回时，占位符被 Token 切片拆分（例如 `{{EC_PII_` 与 `PHONE_1}}` 落在不同数据包），常规正则还原直接失效；
3. **输出格式失控**：模型常常无视 `response_format` 强行包裹 ````json 代码块，破坏下游反序列化契约；
4. **同步写日志拖慢推理延迟**：传统网关在 HTTP 协程中同步写入数据库，导致首字耗时（TTFT）劣化。

**EdgeCat 通过以下六大确定性机制应对上述痛点：**

```
                       ┌──────────────────────────────────────────────┐
                       │          Client (OpenAI SDK / HTTP)          │
                       └──────────────────────┬───────────────────────┘
                                              │ POST /v1/chat/completions
                                              ▼
                        ┌────────────────────────────────────────────┐
                        │  PII Filter: Regex Masker & Memory Vault   │
                        │  (Phone / Email / IPv4 / APIKey Masking)   │
                        └─────────────────────┬──────────────────────┘
                                              ▼
                        ┌────────────────────────────────────────────┐
                        │        Tier Router & Model Aliasing        │
                        └───────┬────────────────────────────┬───────┘
          Local Semaphore Free  │                            │ Local Saturated /
           & TTFT < 3500ms      │                            │ TTFT Exceeded / Refused
                                ▼                            ▼
            ┌───────────────────────┐            ┌───────────────────────┐
            │   Local Tier (Ollama) │            │   Cloud Tier (OpenAI) │
            │   e.g. qwen2.5:7b     │            │   e.g. gpt-4o-mini    │
            └───────────┬───────────┘            └───────────┬───────────┘
                        │                                    │
                        └─────────────────┬──────────────────┘
                                          │ Raw Response / SSE Stream
                                          ▼
                      ┌───────────────────────────────────────────────┐
                      │ Sliding-Window SSE Rehydrator & JSON Guard    │
                      │ (Chunk Stitching + Code Fences Stripping)     │
                      └───────────────────┬───────────────────────────┘
                                          │
                                          ├─► Flush to Client (http.Flusher)
                                          │
                                          ▼ (Non-blocking Bounded Chan)
                      ┌───────────────────────────────────────────────┐
                      │    Async SQLite Logger (modernc.org/sqlite)   │
                      │    WAL + NORMAL PRAGMA (Batch Worker)         │
                      └───────────────────────────────────────────────┘
```

---

## 六大核心架构支柱

### 1. SSE 帧级滑动窗口流式还原 (Frame-Level SSE Rehydration)
- **掩码阶段**：请求进入时，提取中国大陆手机号（含 `+86`/`86` 前缀与空格/短横线分隔）、邮箱、内网 IPv4 及各类 API Key，替换为确定性占位符 `{{EC_PII_<TYPE>_<INDEX>}}`（同值去重，保持上下文一致性），原值隔离保存在当前 Context 的 `Vault` 中。
- **流式拼接**：解析 SSE JSON 帧，按 `choice.index` 及字段（`content`、`reasoning_content`、`tool_calls[].function.arguments`）各自维护独立的滑动窗口缓冲器。当占位符被拆到相邻两个 SSE 事件（包括末尾两个 `}}` 被拆开）时，网关暂存未闭合前缀，待后续事件闭合后完成替换再向下游 `http.Flusher` 输出。

### 2. 并发信号量、TTFT 降级与三态熔断器 (Circuit Breaker & Fallback)
- 不依赖模糊的操作系统 GPU/内存指标，采用带权通道信号量管理本地最大并发数（`max_concurrent_local`）。
- **TTFT 看门狗与内部流式聚合**：向本地发起请求时启动首字计时器。若本地并发满载、网络拒连或超出 `ttft_timeout_ms` 未吐出首个有效 Byte/Chunk，网关在向客户端输出任何内容前立即触发静默降级，无缝重写请求转交云端保底端点（Cloud Tier）。对于路由至本地的非流式请求，网关内部自动以 `stream: true`（附带 `include_usage: true`）拉流并受 `local.stream_idle_timeout_ms` 空闲超时保护，聚合成完整响应返回；若流中途截断返回 `502`，空闲超时返回 `504`。
- **三态熔断器（Closed / Open / Half-Open）**：连续出现 `breaker_failure_threshold` 次本地失败（连接失败、TTFT 超时、5xx、流中断）后进入 Open 状态，在 `breaker_cooldown_ms` 冷却期内直接路由云端不再干等 TTFT，冷却结束后放行单个 Half-Open 探测请求验证恢复。

### 3. 模型别名动态重写 (Model Aliasing)
- 客户端无需感知底层模型差异，统一请求 `default` 或 `gpt-4o-mini`。
- 路由至 Local Tier 时自动重写为配置的本地模型名（如 `qwen2.5:7b`），降级至 Cloud Tier 时重写为云端模型名，并正确重新计算 HTTP `Content-Length` 与路由标头。

### 4. 契约校验与单次自修复闭环 (Strict JSON Guard & Repair Loop)
- 由 `contract.strict_json_enabled` 作为总开关；开关打开后，当请求包含 `response_format: {"type": "json_object"}` 或标头 `X-EdgeCat-Strict-JSON: true` 时，自动剥离输出中多余的 ````json / ```` Markdown 代码块标签与空白注释。
- 若提取后校验仍不合法，受控触发最多 1 次单轮 Prompt 修复调用（带超时限制），杜绝递归死循环。
- **作用范围限于非流式整包响应**：契约自修复需要对完整响应做缓冲与二次调用，与流式首字延迟目标直接冲突，因此 SSE 流式响应不做契约修复（保持首字优先）。

### 5. 无锁异步 SQLite 批量审计 (Async Batch SQLite Logger)
- 引入纯 Go 编写的 `modernc.org/sqlite`，连接初始化时显式开启 `_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)`。
- HTTP 协程仅需向有界 Channel（默认 10,000 容量）发送审计条目，耗时趋近于 0，写满时自动丢弃保护低延迟；后台唯一 Worker 协程按批量阈值（如 50 条）或定时器聚合单事务落库。

### 6. 协议无损透传 (Lossless Wire Passthrough)
- 请求与响应全程不做"结构体重建"：网关只改写它真正要改的字段（`model` 别名重写、被脱敏的文本），其余字段（`tools`、`tool_choice`、`top_p`、`presence_penalty`、`seed`、厂商私有扩展）原样透传；响应侧直接在原始字节上还原占位符，不再"反序列化进结构体再编码回去"。
- 因此 `tools` / `tool_calls` / `reasoning_content`（DeepSeek 等推理模型）/ `logprobs` / 多模态 `content` 数组均可无损穿过，工具调用与多模态客户端无需改造。
- 数值统一以 `json.Number` 承载，`created` 一类整数字面量不会被 float64 重新格式化成科学计数法；多模态 `content` 数组只对其中的 `text` 块做脱敏，图片/音频负载原样转发。

---

## 快速上手

### 方式 A：单文件启动（个人工作站 / 本机或内网裸机）

从 [GitHub Releases](https://github.com/GuoBug/EdgeCat/releases) 下载对应系统架构（Windows / macOS / Linux `amd64` & `arm64`）的纯静态单文件，或从源码编译（`CGO_ENABLED=0`）：
```bash
make build
# 或直接编译：
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/edgecat ./cmd/edgecat
```

使用内置向导一键生成配置并做启动前体检：
```bash
# 1. 生成配置（默认本机回环模式；家庭/内网共享请加 -lan，自动生成随机强子令牌）
./bin/edgecat init -out edgecat.yaml
# ./bin/edgecat init -lan -out edgecat.yaml

# 2. 启动前体检（校验 YAML 安全规约、SQLite 目录写权限，并探测本地/云端连通性；离线校验加 -offline）
./bin/edgecat check -config edgecat.yaml

# 3. 启动网关（查看版本可执行 ./bin/edgecat version）
./bin/edgecat -config edgecat.yaml

# 可选：管理分层记忆常驻规则、事实替代与定时休眠巡检（开启 memory.enabled: true 时配合使用）
./bin/edgecat memory add -config edgecat.yaml -pinned "技术回复保持精炼并附带文件行号"
./bin/edgecat memory sweep -config edgecat.yaml -max-idle 720h
```

### 方式 B：Docker Compose 一键部署（家庭 NAS / Mac mini / 软路由）

镜像基于 `scratch` 构建（零 Shell、非 root `65532:65532`、内置根证书与时区及 `/edgecat ping` 健康检查）：
```bash
# 1. 复制环境变量模板，设置必填的内网客户端子令牌 EDGECAT_CLIENT_TOKEN（及可选云端保底 Key）
cp .env.example .env

# 2. 后台构建并启动（自动通过 host.docker.internal 连接宿主机 Ollama，SQLite 持久化于命名卷）
docker compose up -d
```

### 方式 C：系统常驻守护进程模板
- **Linux (`systemd`)**：参考 [`deploy/systemd/edgecat.service`](deploy/systemd/edgecat.service)（内置 `ExecStartPre` 配置自检与最小权限沙箱隔离）。
- **macOS (`launchd`)**：参考 [`deploy/launchd/dev.patchcat.edgecat.plist`](deploy/launchd/dev.patchcat.edgecat.plist)（适配 Mac mini 常驻网关或 MacBook 开机自启）。

### 核心配置示例 (`configs/edgecat.example.yaml`)
配置支持 `${ENV_VAR}` 与 `${ENV_VAR:-default}` 环境变量展开（鉴权开启时若令牌含未解析变量将拒绝启动）：
```yaml
server:
  host: "127.0.0.1"
  port: 8080
  write_timeout_ms: 120000
  # SSE 专用：长流按"空闲时长"而非"总时长"限流，本地慢速模型可长时间持续输出
  stream_idle_timeout_ms: 300000
  max_request_body_bytes: 10485760

local:
  endpoint: "http://127.0.0.1:11434/v1"
  max_concurrent_local: 2
  ttft_timeout_ms: 3500
  stream_idle_timeout_ms: 30000
  breaker_failure_threshold: 3
  breaker_cooldown_ms: 30000
  model_mapping:
    "default": "qwen2.5:7b"
    "gpt-4o-mini": "qwen2.5:7b"

cloud:
  endpoint: "${EDGECAT_CLOUD_ENDPOINT:-https://api.openai.com/v1}"
  api_key: "${EDGECAT_CLOUD_API_KEY:-}"
  timeout_ms: 60000
  model_mapping:
    "default": "gpt-4o-mini"
    "qwen2.5:7b": "gpt-4o-mini"

filter:
  enabled: true
  mask_phone: true
  mask_email: true
  mask_ipv4: true
  mask_apikey: true

contract:
  strict_json_enabled: true
  max_repair_attempts: 1

audit:
  sqlite_path: "data/edgecat_audit.db"
  batch_size: 50
  flush_interval_ms: 1000
```

---

## 接口说明与生态接入 (Endpoints & Compatibility)

EdgeCat 兼容 **OpenAI ChatCompletion 协议** 的基础对话与工具调用语义，可零改造接入：
- **`POST /v1/chat/completions`**：支持标准非流式 JSON 及实时 SSE 流式（`stream: true`）传输。
- **协议覆盖范围**：`tools` / `tool_choice` / `tool_calls` / `reasoning_content` / 多模态 `content` 数组 / `temperature` / `top_p` / `max_tokens` / `seed` 等字段均可无损透传。
- **尚未实现**：`/v1/embeddings`、`/v1/completions`、`/v1/responses` 等其它端点（请求返回 404）。
- **`GET /health`**：最小化免鉴权探活端点（仅返回 `{"status":"healthy"}`），不泄露上游端点、客户端身份或配额数据。
- **`GET /admin/status`**（别名 `/v1/admin/status`）：需通过鉴权后访问的运维视图，返回本地/云端配置状态、并发占用、熔断器状态、`clients_usage`、`next_quota_reset`、已挂载的 `mutators` 列表及异步审计吞吐指标。
- **`GET /v1/models`**：提供 OpenAI 兼容的逻辑模型列表发现（不泄露后端物理模型名）。

> 💡 **架构决策与演进路线沉淀**：
> - [本地测试与验证指南 (Testing Guide)](docs/testing_guide_zh.md)（单元测试、全链路 Mock、cURL 手工验证与客户端接入）
> - [ADR-0001: 采用 OpenAI 兼容协议作为核心通信协议](docs/adr/0001-openai-wire-protocol_zh.md)（OpenAI Wire Protocol 与 OpenAPI 概念辨析）
> - [ADR-0002: 确立“治理网关本体 + 家庭/小团队内网共享”定位与安全威胁模型](docs/adr/0002-positioning-and-homelab-governance_zh.md)（为什么网关是本体、NAS 局域网共享边界与零落盘威胁模型）
> - [ADR-0003: 双阶段入站扩展接口 `RequestMutator` 设计](docs/adr/0003-two-stage-request-mutator_zh.md)（`StagePreMask` + `StagePostMask` 插件契约、安全不变量与 Go 挂载示例）
> - [ADR-0004: 可选分层记忆插件、受治理生命周期与双区 Prefix-Cache 注入设计](docs/adr/0004-opt-in-layered-memory-plugin_zh.md)（SQLite 读写双句柄、中文 FTS5 `trigram`、双区 Prefix-Cache 保护、时序替代链与冷记忆休眠治理、以及 `HMAC-SHA256` 稳定键）
> - [EdgeCat 项目需求池与演进路线图 (Roadmap)](docs/roadmap_zh.md)（已完成 Phase 1/1.5/2 与 R3.1/R3.2/R3.2.1 全部研发里程碑，以及 R3.3 90 天实测规划）

---

## 典型部署形态与安全边界 (Deployment Topologies & Security Model)

EdgeCat 秉持 **“网关是本体，中枢是用法”** 的极简工程哲学，专注做好横切流式治理层，主要面向以下两类场景（**严禁在无鉴权与 TLS 保护下直接暴露于公网**）：

1. **个人工作站本地守护进程（Localhost Sidecar）**  
   常驻本机 `127.0.0.1:8080`，作为 **PatchCat**（前端可视化 DAG 工作流编排器）、IDE 助手与 CLI 工具的本地算力与隐私底座。对外分享工作流时仅导出不含密钥的 PatchCat DAG JSON，各自连接本机 EdgeCat。
2. **家庭 / 小团队内网共享网关（Homelab / NAS LAN Gateway）**  
   单二进制直接部署在家庭 NAS、Mac mini 或软路由上，供家庭或 2~3 人极客团队的多台设备局域网共用：
   - **Fail-Closed 局域网门卫与可撤销子令牌**：默认监听 `127.0.0.1`。若配置为 `0.0.0.0` 或局域网 IP，必须开启 `auth.enabled: true` 并配置有效 `auth.clients` 令牌才能启动（除非显式设置 `allow_insecure_lan: true`）。云端主 API Key 锁在 NAS 配置文件中，客户端仅持按设备签发的 Bearer 子令牌。
   - **本地免费无限使用，云端降级硬配额**：本地 Ollama 算力不设限；触发云端降级时按客户端执行 `daily_cloud_limit` 每日限额（`0` 无限、`-1` 仅本地、`>0` 每日上限），计数原子持久化于 SQLite `daily_client_cloud_usage` 表，杜绝前端 XSS 或 Agent 死循环刷爆账单。
   - **CORS 默认拒绝与 Chrome PNA**：`allowed_origins` 为空时默认拒绝所有跨域请求；仅对白名单内来源返回 CORS 及 `Access-Control-Allow-Private-Network: true` 响应头。
   - **零隐私落盘威胁模型**：PII `Vault` 为单请求内存生命周期（请求结束即销毁），`audit_logs` 仅记录脱敏计数、客户端名、路由去向与延迟指标，绝不落盘原始对话内容与敏感词明文。

### 客户端零侵入接入示例：
- **桌面与 Web 客户端 (Chatbox / Cherry Studio / NextChat)**：
  - API 格式：选择 `OpenAI API`
  - API 地址 (Base URL)：`http://localhost:8080/v1`
  - API Key：开启 `auth.enabled: true` 时填写对应 `auth.clients` 令牌；本机回环未开鉴权时任意填写（如 `none`）
  - 提示：若桌面客户端（如 Electron 渲染进程）请求携带了 `Origin` 头，需将该来源加入 `server.allowed_origins`（被拒来源会在日志中记录 `[CORS] Rejected origin`）。
- **Python (官方 `openai` SDK)**：
  ```python
  from openai import OpenAI

  # 直接将基地址指向 EdgeCat，无需改动任何业务逻辑
  client = OpenAI(base_url="http://localhost:8080/v1", api_key="none")

  response = client.chat.completions.create(
      model="gpt-4o-mini",  # 逻辑模型名，EdgeCat 自动根据策略重写
      messages=[{"role": "user", "content": "我的电话是 13800138000"}],
      stream=True,
  )
  for chunk in response:
      if chunk.choices[0].delta.content:
          print(chunk.choices[0].delta.content, end="", flush=True)
  ```

---

## 已知限制与边界 (Known Limitations)

- **基于正则的 PII 识别存在漏报/误报边界**：内置规则覆盖中国大陆手机号、邮箱、内网 IPv4、常见 API Key 前缀，以及可选开启的 18 位身份证与 Luhn 校验银行卡（`mask_idcard` / `mask_bankcard`），暂不覆盖非结构化秘密；出站还原也依赖上游模型原样保留 `{{EC_PII_...}}` 占位符。
- **间接 Prompt 注入的占位符外泄风险**：`block_apikey_tool_rehydrate`（默认开启）会阻止在 `tool_calls.arguments` 中还原 `APIKEY` 占位符，但其它类型 PII 在工具参数中仍会还原。
- **降级重算代价**：本地 TTFT 超时或返回 5xx 时，网关会切到云端重新发起同一请求；一旦本地已吐出首字，后续流中断将直接返回 `504` 而不会再切云端。
- **Strict JSON 适用范围**：`strict_json_enabled` 仅对非流式响应生效（识别 `json_object`、`json_schema` 的 JSON 语法与 `X-EdgeCat-Strict-JSON: true`），暂不支持完整 JSON Schema 结构校验与流式修复。

---

> **关于作者**  
> **郭强 (GuoBug)**，Product Engineer，做平台工程也做业务增长。目前主要在折腾 AI 工作流编排、DAG 状态机与确定性系统架构。  
> 开源项目与主页：[https://github.com/GuoBug](https://github.com/GuoBug) · [https://guobug.github.io](https://guobug.github.io)  
> 欢迎就工作流引擎架构、拓扑调度和低门槛开发体验交流指教。

# EdgeCat: Local-First AI Inference Governance Gateway

<p align="center">
  <b>English</b> •
  <a href="README_zh.md">中文</a>
</p>

[![Go Version](https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat&logo=go)](https://go.dev/)
[![CGO_ENABLED](https://img.shields.io/badge/CGO_ENABLED-0-success?style=flat)]()
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Architecture](https://img.shields.io/badge/Architecture-Local--First_Dual--Track-orange)]()

> **EdgeCat** is an ultra-lightweight, deterministic, local-first AI inference governance gateway written in Go 1.26+ and compiled with `CGO_ENABLED=0` pure static binaries.  
> Purpose-built to solve real-world engineering bottlenecks when bridging local edge inference engines (Ollama, vLLM, llama.cpp) with cloud fallback tiers (OpenAI, DeepSeek, Qwen).

---

## Core Pain Points & Engineering Solutions

In local-first and hybrid AI architectures, dispatching traffic directly to local GPU workers introduces four severe operational hazards:
1. **Unreliable GPU Hang Detection**: Operating system memory metrics cannot reliably reflect GPU saturation; stalled local inference hangs downstream client connections indefinitely.
2. **PII Placeholder Fragmentation Across SSE Chunks**: When streaming tokens over Server-Sent Events (SSE), deterministic placeholders are frequently split across token chunk boundaries (e.g., `{{EC_PII_` in Chunk 1 and `PHONE_1}}` in Chunk 2), causing naive regex rehydration to fail.
3. **Contract Drift & Code Fence Violations**: Local LLMs often ignore `response_format` and wrap outputs in unwanted ````json markdown code blocks, breaking downstream strict serialization contracts.
4. **Synchronous Audit Latency Penalties**: Traditional gateways write audit logs directly within the HTTP request goroutine, causing severe Time-To-First-Token (TTFT) degradation.

**EdgeCat addresses these failure modes through six deterministic mechanisms:**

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

## Key Architectural Pillars

### 1. Frame-Level Sliding-Window SSE Rehydration
- **Ingress Masking**: Inbound requests are scanned for Chinese mobile numbers (including `+86`/`86` prefixes and space/hyphen separators), email addresses, private IPv4 subnets (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8), and common API keys. Sensitive entities are substituted with deterministic tokens `{{EC_PII_<TYPE>_<INDEX>}}` and stored in a request-scoped in-memory `Vault`.
- **Egress Rehydration**: Parses SSE JSON frames and maintains independent sliding-window buffers per choice and field (`content`, `reasoning_content`, `tool_calls[].function.arguments`). When a placeholder is split across adjacent SSE events (including a split closing `}}`), the unclosed prefix is held until subsequent events close it, then restored and flushed via `http.Flusher`.

### 2. Concurrency Semaphore, TTFT Fallback & Circuit Breaker
- Replaces OS memory guesswork with a strict channel semaphore (`chan struct{}`) bounded by `max_concurrent_local`.
- **TTFT Watchdog & Stream Aggregation**: When dispatching to the local worker, an independent timer monitors the first byte/chunk. If local concurrency is saturated, connections are refused, or TTFT exceeds `ttft_timeout_ms`, the gateway silently cancels the local context, releases the semaphore, and re-routes to the Cloud Fallback Tier **before any headers are flushed**. For non-streaming client requests routed locally, EdgeCat internally streams from the local tier (`stream: true` with `include_usage`) and aggregates chunks under `local.stream_idle_timeout_ms`, detecting mid-stream truncation (`502`) and stalls (`504`).
- **Closed / Open / Half-Open Circuit Breaker**: After `breaker_failure_threshold` consecutive local failures (connection errors, TTFT timeouts, 5xx, stream stalls), the breaker opens for `breaker_cooldown_ms` and fast-routes requests to cloud without waiting for TTFT, then admits a single half-open probe to test recovery.

### 3. Transparent Model Aliasing
- Upstream applications use unified logical names (e.g., `default` or `gpt-4o-mini`).
- EdgeCat dynamically rewrites the request model: mapping to the configured local model (`qwen2.5:7b`) on the local tier, or the cloud model on fallback, with automatic recalculation of HTTP `Content-Length`.

### 4. Strict JSON Contract Guard & Bounded Repair Loop
- `contract.strict_json_enabled` is the master switch. Once enabled, when `response_format: {"type": "json_object"}` or header `X-EdgeCat-Strict-JSON: true` is present, the gateway strips markdown fences (````json ... ````) and cleans trailing whitespace.
- If syntax validation fails, EdgeCat initiates at most **one bounded repair call** under strict timeout to prompt the model for valid JSON, preventing runaway recursion.
- **Scope is limited to non-streaming, whole-body responses.** Contract repair requires buffering the complete response and issuing a second call, which directly contradicts the first-token latency goal of SSE — streaming responses are therefore never contract-repaired.

### 5. Lock-Free Asynchronous SQLite Batch Audit
- Powered by `modernc.org/sqlite` (pure Go, zero CGO). Uses `_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)` for high-throughput single-writer performance.
- HTTP handlers push audit entries (`RequestID`, `RouteTarget`, `Model`, `LatencyMs`, `TTFTMs`, `PIIRedactedCount`, `Status`) into a bounded channel (capacity 10,000) using a non-blocking `select-default` pattern. A dedicated background worker flushes batches by threshold (50 items) or ticker interval.

### 6. Lossless Wire Passthrough
- Neither direction is ever rebuilt from a typed struct: the gateway rewrites only the fields it actually owns (`model` aliasing, redacted text) and forwards everything else verbatim (`tools`, `tool_choice`, `top_p`, `presence_penalty`, `seed`, vendor extensions). On the egress side placeholders are restored directly on the raw bytes instead of decode-into-struct-then-re-encode.
- As a result `tools` / `tool_calls` / `reasoning_content` (DeepSeek-style reasoning models) / `logprobs` / multimodal `content` arrays all pass through intact, so tool-calling and vision clients need no adaptation.
- Numbers are carried as `json.Number`, so integer literals such as `created` are never reformatted into scientific notation by a float64 round trip. Multimodal `content` arrays are masked part-by-part: only `text` blocks are redacted, image/audio payloads are forwarded untouched.

---

## Quickstart

### Option A: Single Static Binary (Workstation / Bare-Metal LAN)

Download a prebuilt static binary (`windows` / `darwin` / `linux`, `amd64` & `arm64`) from [GitHub Releases](https://github.com/GuoBug/EdgeCat/releases), or build from source (`CGO_ENABLED=0`):
```bash
make build
# Or direct Go build:
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/edgecat ./cmd/edgecat
```

Generate a starter configuration and run the built-in pre-flight check:
```bash
# 1. Generate config (default loopback mode; pass -lan for Homelab/NAS sharing with random strong tokens)
./bin/edgecat init -out edgecat.yaml
# ./bin/edgecat init -lan -out edgecat.yaml

# 2. Pre-flight check (validates YAML invariants, SQLite write permissions, and live upstreams; add -offline to skip network)
./bin/edgecat check -config edgecat.yaml

# 3. Start the gateway (check build info via ./bin/edgecat version)
./bin/edgecat -config edgecat.yaml

# Optional: Manage opt-in layered memory facts & scheduled dormancy sweeps (when memory.enabled: true)
./bin/edgecat memory add -config edgecat.yaml -pinned "Always reply concisely"
./bin/edgecat memory sweep -config edgecat.yaml -max-idle 720h
```

### Option B: Docker Compose (Home NAS / Mac mini / Homelab)

Built `FROM scratch` (zero shell, non-root `65532:65532`, bundled CA certs & `tzdata`, with `/edgecat ping` healthcheck):
```bash
# 1. Copy environment template and set a strong EDGECAT_CLIENT_TOKEN (plus optional cloud fallback key)
cp .env.example .env

# 2. Build and start in background (reaches host Ollama via host.docker.internal; persists SQLite in named volume)
docker compose up -d
```

### Option C: Background Daemon Templates
- **Linux (`systemd`)**: [`deploy/systemd/edgecat.service`](deploy/systemd/edgecat.service) (includes `ExecStartPre` validation and filesystem sandboxing).
- **macOS (`launchd`)**: [`deploy/launchd/dev.patchcat.edgecat.plist`](deploy/launchd/dev.patchcat.edgecat.plist) (for Mac mini homelab servers or MacBook sidecars).

### Example Configuration (`configs/edgecat.example.yaml`)
Supports `${ENV_VAR}` and `${ENV_VAR:-default}` expansion (unresolved variables in enabled auth tokens fail closed at startup):
```yaml
server:
  host: "127.0.0.1"
  port: 8080
  write_timeout_ms: 120000
  # SSE only: streams are bounded by idle time, not total duration, so slow
  # local models can keep producing tokens for as long as they need.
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

## Endpoints & Ecosystem Integration

EdgeCat is wire-compatible with the **OpenAI ChatCompletion Protocol** for chat and tool-calling semantics, allowing zero-code drop-in proxying:
- **`POST /v1/chat/completions`**: Supports standard JSON responses and low-latency SSE streaming (`stream: true`).
- **Protocol coverage**: `tools` / `tool_choice` / `tool_calls` / `reasoning_content` / multimodal `content` arrays / `temperature` / `top_p` / `max_tokens` / `seed` are all forwarded losslessly.
- **Not implemented**: `/v1/embeddings`, `/v1/completions`, `/v1/responses` (these return 404).
- **`GET /health`**: Minimal unauthenticated liveness probe (`{"status":"healthy"}`); does not expose upstream endpoints, client identities, or quota counters.
- **`GET /admin/status`** (alias `/v1/admin/status`): Authenticated operational view exposing local/cloud configuration status, concurrency slots, circuit breaker state, `clients_usage`, `next_quota_reset`, registered `mutators`, and audit throughput.
- **`GET /v1/models`**: Provides OpenAI-compatible logical model catalog discovery (without leaking physical backend model names).

> 💡 **Architecture Decision Records & Roadmap**:
> - [Testing & Verification Guide](docs/testing_guide.md) (Automated test suites, end-to-end mocks, cURL inspection, client pairing)
> - [ADR-0001: Adoption of OpenAI-Compatible Wire Protocol](docs/adr/0001-openai-wire-protocol.md) (Wire Protocol vs. OpenAPI/Swagger disambiguation)
> - [ADR-0002: Product Positioning, Homelab LAN Sharing & Threat Model](docs/adr/0002-positioning-and-homelab-governance.md) ("Gateway as Core, Hub as Usage", NAS LAN sharing boundaries, and zero-disk PII threat model)
> - [ADR-0003: Two-Stage `RequestMutator` Inbound Extension Hook](docs/adr/0003-two-stage-request-mutator.md) (`StagePreMask` + `StagePostMask` plugin contract, security invariants, and Go usage example)
> - [ADR-0004: Opt-In Layered Memory Plugin, Governed Lifecycle & Prefix-Cache Two-Zone Injection](docs/adr/0004-opt-in-layered-memory-plugin.md) (Dual Writer/Reader SQLite pools, CJK FTS5 `trigram`, two-zone Prefix-Cache preservation, temporal `SupersedeFact` chains, dormancy governance, and `HMAC-SHA256` stable PII keys)
> - [EdgeCat Requirements Backlog & Evolution Roadmap](docs/roadmap.md) (Completed Phase 1/1.5/2 & R3.1/R3.2/R3.2.1 engineering milestones, plus R3.3 90-day telemetry study)

---

## Deployment Topologies & Security Model

Guided by the principle that **"the gateway is the core, while a 'Personal AI Hub' is a usage pattern"**, EdgeCat focuses strictly on horizontal streaming governance across two primary topologies (**do not expose directly to the public internet without TLS and authentication**):

1. **Localhost Developer Sidecar**  
   Runs on `127.0.0.1:8080` as the local runtime companion for **PatchCat** (visual DAG workflow orchestrator), IDE coding assistants, and CLI agents. Workflows are shared via stateless PatchCat DAG JSON definitions rather than exposing live server endpoints.
2. **Homelab / Small-Team LAN Gateway (NAS / Home Server)**  
   Runs as a ~12MB static binary on a home NAS, Mac mini, or router to serve 2–3 people across multiple devices on a trusted local network:
   - **Fail-Closed LAN Guard & Revocable Sub-Tokens**: Binds `127.0.0.1` by default. Binding to `0.0.0.0` or a LAN IP fails startup unless `auth.enabled: true` is configured with valid `auth.clients` tokens (or `allow_insecure_lan: true` is explicitly set). Master Cloud API Keys remain on the NAS; client devices use revocable Bearer sub-tokens.
   - **Unlimited Free Local Compute, Capped Paid Cloud Fallback**: Local Ollama traffic runs uncapped, while paid cloud fallback calls are enforced by per-device `daily_cloud_limit` quotas (`0` unlimited, `-1` local-only, `>0` daily cap) persisted in SQLite (`daily_client_cloud_usage`).
   - **Default-Deny CORS & PNA**: Cross-origin requests are denied by default (`allowed_origins: []`). Only explicitly allowlisted origins receive CORS and Chrome Private Network Access (`Access-Control-Allow-Private-Network: true`) headers.
   - **Zero-Disk PII Threat Model**: The PII `Vault` is ephemeral and request-scoped in RAM. `audit_logs` stores only operational telemetry (`request_id`, `client_name`, `route_target`, `model`, `latency_ms`, `ttft_ms`, `pii_redacted_count`, `status`)—never raw prompts or plaintext PII.

### Zero-Invasiveness Client Setup:
- **Desktop & Web Clients (Chatbox / Cherry Studio / NextChat)**:
  - API Provider: Select `OpenAI API`
  - Base URL: `http://localhost:8080/v1`
  - API Key: Your client token from `auth.clients` when `auth.enabled: true`, or any value (e.g., `none`) on local loopback with auth disabled.
  - Note: If a desktop/Electron client sends an `Origin` header, add that origin to `server.allowed_origins` (rejected origins are logged as `[CORS] Rejected origin`).
- **Python (Official `openai` SDK)**:
  ```python
  from openai import OpenAI

  # Simply point Base URL to EdgeCat; zero business code changes required
  client = OpenAI(base_url="http://localhost:8080/v1", api_key="none")

  response = client.chat.completions.create(
      model="gpt-4o-mini",  # Logical model name rewritten dynamically by gateway
      messages=[{"role": "user", "content": "My phone is 13800138000"}],
      stream=True,
  )
  for chunk in response:
      if chunk.choices[0].delta.content:
          print(chunk.choices[0].delta.content, end="", flush=True)
  ```

---

## Known Limitations

- **Regex-based PII detection**: Built-in rules cover Chinese mobile numbers, emails, private IPv4 addresses, common API key prefixes, and opt-in Chinese 18-digit IDs / Luhn-validated bank cards (`mask_idcard`, `mask_bankcard`); unstructured secrets are not matched. Rehydration also assumes the upstream LLM echoes `{{EC_PII_...}}` placeholders verbatim.
- **Placeholder exfiltration via indirect prompt injection**: `block_apikey_tool_rehydrate` (enabled by default) keeps `APIKEY` placeholders redacted inside `tool_calls.arguments`; other PII types in tool arguments are still rehydrated.
- **Fallback re-computation**: If local inference times out on TTFT or returns 5xx, EdgeCat re-dispatches the request to the cloud tier; once the first local token arrives, mid-stream stalls fail with `504` instead of falling back.
- **Strict JSON scope**: `strict_json_enabled` validates `json_object` / `json_schema` (syntax-level) and `X-EdgeCat-Strict-JSON: true` on non-streaming responses only; full JSON Schema structural enforcement and SSE stream repair are not implemented.

---

> **About the Author**  
> **Guo Qiang (GuoBug)**, Product Engineer specializing in platform engineering and growth. Currently focused on AI workflow orchestration, DAG state machines, and deterministic system architectures.  
> Open Source & Homepage: [https://github.com/GuoBug](https://github.com/GuoBug) · [https://guobug.github.io](https://guobug.github.io)  
> Inquiries and discussions on workflow engine architecture, topological scheduling, and developer experience are warmly welcomed.

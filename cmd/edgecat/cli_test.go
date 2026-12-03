package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/patchcat-dev/edgecat/internal/config"
)

func TestRunInit_ModesAndOverwriteGuard(t *testing.T) {
	tmp := t.TempDir()

	// 1. Default workstation mode
	localOut := filepath.Join(tmp, "workstation.yaml")
	var out, errBuf bytes.Buffer
	if code := runInit([]string{"-out", localOut}, &out, &errBuf); code != 0 {
		t.Fatalf("runInit workstation failed (code %d): %s", code, errBuf.String())
	}
	cfg, err := config.LoadConfig(localOut)
	if err != nil {
		t.Fatalf("LoadConfig on workstation.yaml failed: %v", err)
	}
	if cfg.Server.Host != "127.0.0.1" || cfg.Auth.Enabled {
		t.Fatalf("unexpected workstation config: host=%q auth=%v", cfg.Server.Host, cfg.Auth.Enabled)
	}

	// 2. Refuses overwrite without -force
	errBuf.Reset()
	if code := runInit([]string{"-out", localOut}, &out, &errBuf); code == 0 {
		t.Fatal("expected runInit to refuse overwriting existing file without -force")
	}

	// 3. Overwrite with -lan -force generates cryptographic tokens & passes Fail-Closed guard
	out.Reset()
	errBuf.Reset()
	if code := runInit([]string{"-out", localOut, "-lan", "-force"}, &out, &errBuf); code != 0 {
		t.Fatalf("runInit -lan -force failed (code %d): %s", code, errBuf.String())
	}
	lanCfg, err := config.LoadConfig(localOut)
	if err != nil {
		t.Fatalf("LoadConfig on lan yaml failed: %v", err)
	}
	if lanCfg.Server.Host != "0.0.0.0" || !lanCfg.Auth.Enabled || len(lanCfg.Auth.Clients) != 2 {
		t.Fatalf("unexpected lan config: %+v", lanCfg)
	}
	if !strings.HasPrefix(lanCfg.Auth.Clients[0].Token, "ec-") || len(lanCfg.Auth.Clients[0].Token) != 35 {
		t.Fatalf("expected 35-char random ec- token, got %q", lanCfg.Auth.Clients[0].Token)
	}
	if lanCfg.Auth.Clients[0].Token == lanCfg.Auth.Clients[1].Token {
		t.Fatal("expected distinct tokens per client")
	}

	// 4. Docker mode sets container paths
	dockerOut := filepath.Join(tmp, "docker.yaml")
	if code := runInit([]string{"-out", dockerOut, "-docker"}, &out, &errBuf); code != 0 {
		t.Fatalf("runInit -docker failed (code %d): %s", code, errBuf.String())
	}
	dockerCfg, err := config.LoadConfig(dockerOut)
	if err != nil {
		t.Fatalf("LoadConfig on docker.yaml failed: %v", err)
	}
	if dockerCfg.Audit.SQLitePath != "/var/lib/edgecat/edgecat_audit.db" {
		t.Fatalf("unexpected docker audit path: %q", dockerCfg.Audit.SQLitePath)
	}
}

func TestRunCheck_OfflineAndLiveProbes(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "edgecat.yaml")
	var out, errBuf bytes.Buffer
	if code := runInit([]string{"-out", cfgPath}, &out, &errBuf); code != 0 {
		t.Fatalf("init failed: %s", errBuf.String())
	}

	// Rewrite audit.sqlite_path inside temp dir so test stays hermetic
	raw, _ := os.ReadFile(cfgPath)
	updated := strings.ReplaceAll(string(raw), `"data/edgecat_audit.db"`, `"`+filepath.ToSlash(filepath.Join(tmp, "data", "audit.db"))+`"`)
	_ = os.WriteFile(cfgPath, []byte(updated), 0600)

	// 1. Offline check passes without any live server
	out.Reset()
	errBuf.Reset()
	if code := runCheck([]string{"-config", cfgPath, "-offline"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected offline check to pass, got code %d: %s", code, errBuf.String())
	}

	// 2. Live check with mock Local Tier server passes
	mockOllama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"qwen2.5:7b"}]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer mockOllama.Close()

	withMock := strings.ReplaceAll(updated, `"http://127.0.0.1:11434/v1"`, `"`+mockOllama.URL+`/v1"`)
	_ = os.WriteFile(cfgPath, []byte(withMock), 0600)

	out.Reset()
	errBuf.Reset()
	if code := runCheck([]string{"-config", cfgPath, "-timeout", "1000"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected live check with mock local tier to pass, got code %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Local Tier reachable") {
		t.Fatalf("expected Local Tier reachable in output, got: %s", out.String())
	}

	// 3. Live check fails when both tiers are unreachable/unconfigured
	dead := strings.ReplaceAll(updated, `"http://127.0.0.1:11434/v1"`, `"http://127.0.0.1:1/v1"`)
	_ = os.WriteFile(cfgPath, []byte(dead), 0600)
	out.Reset()
	errBuf.Reset()
	if code := runCheck([]string{"-config", cfgPath, "-timeout", "300"}, &out, &errBuf); code == 0 {
		t.Fatal("expected live check to return non-zero when neither tier is reachable")
	}
}

func TestRunPing_HealthyAndUnhealthy(t *testing.T) {
	healthySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
	}))
	defer healthySrv.Close()

	var out, errBuf bytes.Buffer
	if code := runPing([]string{"-url", healthySrv.URL + "/health"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected ping to succeed, got code %d: %s", code, errBuf.String())
	}

	// Verify 0.0.0.0 config resolves to 127.0.0.1
	tmpCfg := filepath.Join(t.TempDir(), "lan.yaml")
	_ = os.WriteFile(tmpCfg, []byte(`
server:
  host: "0.0.0.0"
  port: 18080
auth:
  enabled: true
  clients:
    - name: "a"
      token: "ec-123"
`), 0600)
	u, err := resolveHealthURL(tmpCfg, "")
	if err != nil {
		t.Fatalf("resolveHealthURL failed: %v", err)
	}
	if u != "http://127.0.0.1:18080/health" {
		t.Fatalf("expected http://127.0.0.1:18080/health, got %q", u)
	}

	// Unreachable URL returns exit code 1
	out.Reset()
	errBuf.Reset()
	if code := runPing([]string{"-url", "http://127.0.0.1:1/health", "-timeout", "200"}, &out, &errBuf); code == 0 {
		t.Fatal("expected ping against closed port to fail")
	}
}

func TestRunMemory_EndToEndLifecycle_PIIProtection_And_MultiClientGuard(t *testing.T) {
	tmp := t.TempDir()
	lanCfgPath := filepath.Join(tmp, "lan.yaml")
	var out, errBuf bytes.Buffer

	if code := runInit([]string{"-out", lanCfgPath, "-lan"}, &out, &errBuf); code != 0 {
		t.Fatalf("runInit -lan failed: %s", errBuf.String())
	}

	// Point memory.sqlite_path inside temp dir
	memDBPath := filepath.Join(tmp, "memory.db")
	raw, _ := os.ReadFile(lanCfgPath)
	updated := strings.ReplaceAll(string(raw), `"data/edgecat_memory.db"`, `"`+filepath.ToSlash(memDBPath)+`"`)
	_ = os.WriteFile(lanCfgPath, []byte(updated), 0600)

	// 1. Multi-client config without explicit -client must fail closed (exit code 2)
	out.Reset()
	errBuf.Reset()
	if code := runMemory([]string{"add", "-config", lanCfgPath, "某条未指定客户端的事实"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit code 2 when -client omitted on multi-client config, got %d: %s", code, errBuf.String())
	}

	// 2. Add pinned rule with PII -> verify PII is sanitized before storage
	const rawPhone = "13800138000"
	out.Reset()
	errBuf.Reset()
	if code := runMemory([]string{"add", "-config", lanCfgPath, "-client", "workstation", "-pinned", "-tags", "rule", "值班告警联系手机 " + rawPhone}, &out, &errBuf); code != 0 {
		t.Fatalf("memory add pinned failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "id=1") {
		t.Fatalf("expected id=1 in output, got: %s", out.String())
	}

	// 3. Add unpinned fact (#2), supersede it (#2 -> #3), and add short-term summary
	out.Reset()
	errBuf.Reset()
	if code := runMemory([]string{"add", "-config", lanCfgPath, "-client", "workstation", "网关旧端口是 5432"}, &out, &errBuf); code != 0 {
		t.Fatalf("memory add #2 failed: %s", errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := runMemory([]string{"supersede", "-config", lanCfgPath, "-client", "workstation", "-id", "2", "-quote", "adr-port-migration", "网关当前监听端口为 8080"}, &out, &errBuf); code != 0 {
		t.Fatalf("memory supersede failed: %s", errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := runMemory([]string{"short-term", "-config", lanCfgPath, "-client", "workstation", "-ttl", "15m", "正在执行 CLI 回归测试"}, &out, &errBuf); code != 0 {
		t.Fatalf("memory short-term failed: %s", errBuf.String())
	}

	// 4. List JSON: verify zero plaintext PII, #2 superseded excluded, #1 + #3 + short-term present
	out.Reset()
	errBuf.Reset()
	if code := runMemory([]string{"list", "-config", lanCfgPath, "-client", "workstation", "-json"}, &out, &errBuf); code != 0 {
		t.Fatalf("memory list -json failed: %s", errBuf.String())
	}
	jsonStr := out.String()
	if strings.Contains(jsonStr, rawPhone) {
		t.Fatalf("plaintext phone leaked into CLI memory storage: %s", jsonStr)
	}
	var parsed struct {
		Client    string `json:"client"`
		Facts     []any  `json:"facts"`
		ShortTerm []any  `json:"short_term"`
	}
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("decode list json: %v", err)
	}
	if parsed.Client != "workstation" || len(parsed.Facts) != 2 || len(parsed.ShortTerm) != 1 {
		t.Fatalf("unexpected list json payload: %s", jsonStr)
	}

	// 5. Query old keyword "5432" via CLI -> chases lineage to "8080"
	out.Reset()
	errBuf.Reset()
	if code := runMemory([]string{"list", "-config", lanCfgPath, "-client", "workstation", "-query", "5432"}, &out, &errBuf); code != 0 {
		t.Fatalf("memory list -query failed: %s", errBuf.String())
	}
	if !strings.Contains(out.String(), "8080") {
		t.Fatalf("expected lineage chase to 8080 in query output, got: %s", out.String())
	}

	// 6. Quote-missing -> Wake -> Sweep maintenance flow
	out.Reset()
	errBuf.Reset()
	if code := runMemory([]string{"quote-missing", "-config", lanCfgPath, "-client", "workstation", "-id", "3"}, &out, &errBuf); code != 0 {
		t.Fatalf("memory quote-missing failed: %s", errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := runMemory([]string{"wake", "-config", lanCfgPath, "-client", "workstation", "-id", "3"}, &out, &errBuf); code != 0 {
		t.Fatalf("memory wake failed: %s", errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := runMemory([]string{"sweep", "-config", lanCfgPath, "-max-idle", "720h"}, &out, &errBuf); code != 0 {
		t.Fatalf("memory sweep failed: %s", errBuf.String())
	}
	if !strings.Contains(out.String(), "Maintenance complete") {
		t.Fatalf("unexpected sweep output: %s", out.String())
	}
}

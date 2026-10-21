// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Tests that run every PEP caller sample against the fake platform through the three-feature flow.

package callers_test

// 모든 호출 샘플(P1 Go·curl·Python·TypeScript·Java, P2 SDK, P3 OPA 호환, P4 OPA 위임, P6 NGINX, P7 gRPC)을
// 시험용 가짜 플랫폼(samples/fake-platform)에 붙여 세 기능 흐름이 끝까지 가는지 본다:
// 공개 허용 → 민감 허용(mask) → 기밀 추가 인증 → 더 강한 토큰으로 허용 → 위험 신호(risky_ip) 뒤 차단.
// 언어 실행기(jq·python3·node·java)가 없으면 그 샘플만 건너뛴다.

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/k-ztop/platform/samples/fake-platform/fake"
	"github.com/open-policy-agent/opa/v1/rego"
)

var bins = map[string]string{}

func TestMain(m *testing.M) {
	dir, _ := os.MkdirTemp("", "pep-callers")
	for name, pkg := range map[string]string{"rest-go": "./rest/go", "sdk-go": "./sdk-go", "grpc": "./grpc"} {
		out := filepath.Join(dir, name)
		if runtime.GOOS == "windows" {
			out += ".exe" // exec looks up a path without an extension only through PATHEXT
		}
		if b, err := exec.CommandContext(context.Background(), "go", "build", "-o", out, pkg).CombinedOutput(); err != nil { //nolint:gosec // test builds its own sample packages
			_, _ = os.Stderr.Write(b)
			os.Exit(1)
		}
		bins[name] = out
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

type target struct {
	url, grpc string
	p         *fake.Platform
}

func start(t *testing.T) target {
	t.Helper()
	p := fake.New()
	s := httptest.NewServer(p.Handler())
	t.Cleanup(s.Close)
	l, _ := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	go func() { _ = p.ServeGRPC(l) }()
	t.Cleanup(func() { _ = l.Close() })
	return target{url: s.URL, grpc: l.Addr().String(), p: p}
}

// syncBuffer is a bytes.Buffer safe for the child process writing and the test reading at once.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// run starts a sample, sends risky_ip once step ③ has begun, and checks the whole story.
func run(t *testing.T, tg target, cmd *exec.Cmd) {
	t.Helper()
	cmd.Env = append(os.Environ(), "ZTOP_PEP_URL="+tg.url, "ZTOP_GRPC_ADDR="+tg.grpc, "ZTOP_FAKE=1", "ZTOP_WAIT=20",
		"PYTHONIOENCODING=utf-8") // the test reads UTF-8 (Windows would print the code page)
	var out syncBuffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	sent := false
	deadline := time.After(40 * time.Second)
	for {
		select {
		case err := <-done:
			s := out.String()
			if err != nil {
				t.Fatalf("exit %v\n%s", err, s)
			}
			for _, want := range []string{"공개(O) → 허용", "민감(S) → 허용", "기밀(C) → 추가 인증 필요", "③ 차단", "→ 거부"} {
				if !strings.Contains(s, want) {
					t.Errorf("output lacks %q\n%s", want, s)
				}
			}
			if strings.Count(s, "기밀(C) → 허용") != 1 {
				t.Errorf("stronger token must open C once\n%s", s)
			}
			if !strings.Contains(s, "DENY_BLOCKED") {
				t.Errorf("block must say DENY_BLOCKED\n%s", s)
			}
			return
		case <-deadline:
			_ = cmd.Process.Kill()
			t.Fatalf("timeout\n%s", out.String())
		case <-time.After(100 * time.Millisecond):
			if !sent && strings.Contains(out.String(), "③") {
				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, tg.url+"/pip/v1/sources/siem/events", strings.NewReader(`{"incident":"risky_ip","user":"u-1024"}`))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Content-Type", "application/json")
				res, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_ = res.Body.Close()
				sent = true
			}
		}
	}
}

func need(t *testing.T, tools ...string) {
	for _, x := range tools {
		if _, err := exec.LookPath(x); err != nil {
			t.Skipf("%s not installed", x)
		}
	}
}

func TestP1RestGo(t *testing.T) {
	run(t, start(t), exec.CommandContext(t.Context(), bins["rest-go"])) //nolint:gosec // binary built by TestMain
}
func TestP2SDK(t *testing.T) {
	run(t, start(t), exec.CommandContext(t.Context(), bins["sdk-go"])) //nolint:gosec // binary built by TestMain
}
func TestP7GRPC(t *testing.T) {
	run(t, start(t), exec.CommandContext(t.Context(), bins["grpc"])) //nolint:gosec // binary built by TestMain
}
func TestP1RestCurl(t *testing.T) {
	need(t, "curl", "jq")
	run(t, start(t), exec.CommandContext(t.Context(), "bash", "rest/curl/flow.sh"))
}
func TestP3OPACompat(t *testing.T) {
	need(t, "curl", "jq")
	run(t, start(t), exec.CommandContext(t.Context(), "bash", "opa-compat/flow.sh"))
}
func TestP6Nginx(t *testing.T) {
	need(t, "curl", "jq")
	run(t, start(t), exec.CommandContext(t.Context(), "bash", "nginx/flow.sh"))
}
func TestP1RestPython(t *testing.T) {
	need(t, "python3")
	run(t, start(t), exec.CommandContext(t.Context(), "python3", "rest/python/flow.py"))
}
func TestP1RestTS(t *testing.T) {
	need(t, "node")
	run(t, start(t), exec.CommandContext(t.Context(), "node", "--disable-warning=ExperimentalWarning", "rest/ts/flow.ts"))
}
func TestP1RestJava(t *testing.T) {
	need(t, "java")
	run(t, start(t), exec.CommandContext(t.Context(), "java", "-Dstdout.encoding=UTF-8", "rest/java/Flow.java"))
}
func TestP1RestJavaScript(t *testing.T) {
	need(t, "node")
	run(t, start(t), exec.CommandContext(t.Context(), "node", "rest/js/flow.mjs"))
}
func TestP1RestPHP(t *testing.T) {
	need(t, "php")
	run(t, start(t), exec.CommandContext(t.Context(), "php", "rest/php/flow.php"))
}

// TestP1RestPowerShell runs the sample in PowerShell 7 (pwsh) or, on Windows, Windows PowerShell 5.1.
func TestP1RestPowerShell(t *testing.T) {
	ps := "pwsh"
	if _, err := exec.LookPath(ps); err != nil && runtime.GOOS == "windows" {
		ps = "powershell"
	}
	need(t, ps)
	run(t, start(t), exec.CommandContext(t.Context(), ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", "rest/powershell/flow.ps1"))
}

// TestP1RestCSharp builds the .NET 8 sample first (the build is slower than the story's time limit).
func TestP1RestCSharp(t *testing.T) {
	need(t, "dotnet")
	out := t.TempDir()
	if b, err := exec.CommandContext(t.Context(), "dotnet", "build", "rest/csharp", "-c", "Release", "-o", out, "-nologo").CombinedOutput(); err != nil { //nolint:gosec // G204: fixed dotnet/cargo build of the repo sample into t.TempDir (test only)
		t.Fatalf("dotnet build: %v\n%s", err, b)
	}
	run(t, start(t), exec.CommandContext(t.Context(), filepath.Join(out, "ztop-sample-caller"))) //nolint:gosec // G204: runs the binary built above into t.TempDir
}

// TestP1RestRust builds the sample with its lock file first (cargo fetches the two pinned crates once).
func TestP1RestRust(t *testing.T) {
	need(t, "cargo")
	out := t.TempDir()
	if b, err := exec.CommandContext(t.Context(), "cargo", "build", "--release", "--locked", "--manifest-path", "rest/rust/Cargo.toml", "--target-dir", out).CombinedOutput(); err != nil { //nolint:gosec // G204: fixed dotnet/cargo build of the repo sample into t.TempDir (test only)
		t.Fatalf("cargo build: %v\n%s", err, b)
	}
	run(t, start(t), exec.CommandContext(t.Context(), filepath.Join(out, "release", "ztop-sample-caller"))) //nolint:gosec // G204: runs the binary built above into t.TempDir
}

// P4: 기관 OPA 정책이 http.send로 K-ZTOP에 묻고, 기관 규칙과 K-ZTOP 판단이 모두 허용해야 허용.
func TestP4OPADelegate(t *testing.T) {
	tg := start(t)
	src, err := os.ReadFile("opa-delegate/ztop_delegate.rego")
	if err != nil {
		t.Fatal(err)
	}
	eval := func(dept, acr, grade string) map[string]any {
		t.Helper()
		r := rego.New(rego.Query("data.ztop.delegate.result"), rego.Module("ztop_delegate.rego", string(src)),
			rego.Input(map[string]any{"user": map[string]any{"id": "u-1024", "id_token": fake.Token("u-1024", acr), "department": dept},
				"resource": map[string]any{"id": "/demo/pages/" + grade, "grade": grade}, "action": "read"}),
			rego.Store(nil), rego.Data(map[string]any{"ztop_config": map[string]any{"pep_url": tg.url}}))
		rs, err := r.Eval(context.Background())
		if err != nil || len(rs) == 0 {
			t.Fatalf("rego: %v %v", rs, err)
		}
		return rs[0].Expressions[0].Value.(map[string]any)
	}
	if r := eval("hr", "loa2", "S"); r["allow"] != true || len(r["obligations"].([]any)) != 1 {
		t.Fatalf("hr S: %v", r)
	}
	if r := eval("sales", "loa2", "O"); r["allow"] != false || r["reason"] != "org_policy" {
		t.Fatalf("org rule must still apply: %v", r)
	}
	if r := eval("hr", "loa2", "C"); r["allow"] != false || len(r["step_up"].([]any)) != 1 {
		t.Fatalf("C needs step-up: %v", r)
	}
	if r := eval("hr", "loa3", "C"); r["allow"] != true {
		t.Fatalf("C at loa3: %v", r)
	}
	e, _ := fake.FromRecord("t", fake.Record{Incident: "risky_ip", User: "u-1024"})
	_ = tg.p.Accept(e)
	if r := eval("hr", "loa3", "O"); r["allow"] != false || r["reason"] != "DENY_BLOCKED" {
		t.Fatalf("blocked: %v", r)
	}
	tg.url = "http://127.0.0.1:1" // PEP Agent에 닿지 않으면 거부
	if r := eval("hr", "loa3", "O"); r["allow"] != false || r["reason"] != "ztop_unreachable" {
		t.Fatalf("unreachable: %v", r)
	}
}

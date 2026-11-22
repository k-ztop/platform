// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: PEP caller sample in Go that uses the pepsdk library to ask, enforce obligations, step up and cache.

// P2 PEP SDK (Go) - 앱 안에 PEP를 넣는 경우. runtime/pepsdk 로 판단을 묻고, 의무를 직접 집행하고(Enforcer),
// 추가 인증(StepUp)과 캐시(ttl 동안 다시 묻지 않음)·failsafe를 SDK에 맡긴다.
// 세 기능을 한 흐름으로: ① 인증 ② 권한 확인(의무 집행) ③ 차단(위험 신호 뒤 같은 요청이 막힘, 캐시는 Invalidate로 비움).
//
//	ZTOP_PEP_URL=http://127.0.0.1:8280 ZTOP_ID_TOKEN=… ZTOP_ID_TOKEN_STEPUP=… ZTOP_DEVICE_ID=… go run ./sdk-go
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/k-ztop/platform/runtime/pepsdk"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func subOf(tok string) string {
	p := strings.Split(tok, ".")
	if len(p) < 2 {
		return ""
	}
	b, _ := base64.RawURLEncoding.DecodeString(strings.TrimRight(p[1], "="))
	var c struct{ Sub string }
	_ = json.Unmarshal(b, &c)
	return c.Sub
}

func request(tok, grade string) pepsdk.Request {
	props := map[string]any{"id_token": tok}
	if dev := os.Getenv("ZTOP_DEVICE_ID"); dev != "" { // 실제 설치: 민감·기밀은 기기 상태를 본다(없으면 DENY_DEVICE)
		props["device_id"] = dev
	}
	return pepsdk.Request{
		Subject:  pepsdk.Entity{Type: "user", ID: subOf(tok), Properties: props},
		Resource: pepsdk.Entity{Type: "web_page", ID: env("ZTOP_RESOURCE_PREFIX", "/demo/pages/") + grade, Properties: map[string]any{"n2sf_grade": grade}},
		Action:   pepsdk.Action{Name: "read"},
	}
}

// 의무 처리기: 이 앱이 실제로 할 수 있는 것만 둔다. 처리기가 없는 의무가 오면 Enforcer가 허가를 쓰지 않는다.
var enforcer = &pepsdk.Enforcer{Handlers: map[string]pepsdk.ObligationHandler{
	"mask": func(_ context.Context, o pepsdk.Obligation) error {
		fmt.Printf("      집행: 화면에서 %v 칸을 가림\n", o.Params["fields"])
		return nil
	},
	"watermark": func(context.Context, pepsdk.Obligation) error {
		fmt.Println("      집행: 화면에 워터마크")
		return nil
	},
	"session_ttl": func(_ context.Context, o pepsdk.Obligation) error {
		fmt.Printf("      집행: 세션 %v초 뒤 끝냄\n", o.Params["seconds"])
		return nil
	},
}}

func show(ctx context.Context, label string, d pepsdk.Decision) bool {
	if o, ok := pepsdk.StepUp(d); ok {
		fmt.Printf("   %s → 추가 인증 필요: %v (%v초 안 인증)\n", label, o.Params["acr_values"], o.Params["max_age"])
		return false
	}
	if !d.Decision {
		fmt.Printf("   %s → 거부 %s\n", label, strings.Join(d.Context.ReasonCodes, ","))
		return false
	}
	fmt.Printf("   %s → 허용 (%s)\n", label, d.Source)
	if ok, err := enforcer.Enforce(ctx, d); !ok {
		fmt.Printf("      의무를 집행하지 못해 허가를 쓰지 않음: %v\n", err)
		return false
	}
	return true
}

// mtlsClient is an HTTP client with the PEP certificate for ztop-events (internal CA).
func mtlsClient(cert, key, ca string) (*http.Client, error) {
	kp, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(ca) //nolint:gosec // the operator names the CA file
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(b)
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates: []tls.Certificate{kp}, RootCAs: pool, MinVersion: tls.VersionTLS12}}}, nil
}

func fakeToken(base, sub, acr string) string {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, base+"/fake/token?sub="+sub+"&acr="+acr, nil)
	if err != nil {
		return ""
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return ""
	}
	defer res.Body.Close()
	var t struct {
		IDToken string `json:"id_token"`
	}
	_ = json.NewDecoder(res.Body).Decode(&t)
	return t.IDToken
}

func main() {
	base := strings.TrimRight(env("ZTOP_PEP_URL", "http://127.0.0.1:8280"), "/")
	tok, strong := os.Getenv("ZTOP_ID_TOKEN"), os.Getenv("ZTOP_ID_TOKEN_STEPUP")
	if os.Getenv("ZTOP_FAKE") == "1" {
		tok, strong = fakeToken(base, "u-1024", "loa2"), fakeToken(base, "u-1024", "loa3")
	}
	if tok == "" {
		fmt.Fprintln(os.Stderr, "ZTOP_ID_TOKEN (통합 로그인 ID 토큰)이 필요합니다")
		os.Exit(2)
	}
	// 실제 설치: PDP 주소 + PEP 인증서(mTLS) HTTP 클라이언트, 또는 같은 서버의 PEP Agent 주소.
	cfg := pepsdk.Config{PDP: base, Failsafe: env("ZTOP_FAILSAFE", pepsdk.FailDeny)}
	// 선택: 집행 이벤트(F3)를 ztop-events로 - 판단마다 kr.ztop.enforcement.v1(online·cache·offline). PEP 인증서(mTLS)가
	// 있어야 한다. 같은 서버의 PEP Agent에 물으면 Agent가 online 판단을 이미 내므로 SDK의 캐시·failsafe 판단만 보낸다.
	if u := os.Getenv("ZTOP_EVENTS_URL"); u != "" {
		hc, err := mtlsClient(os.Getenv("ZTOP_CERT"), os.Getenv("ZTOP_KEY"), os.Getenv("ZTOP_CA"))
		if err != nil {
			fmt.Fprintln(os.Stderr, "ZTOP_EVENTS_URL:", err)
			os.Exit(2)
		}
		cfg.Events = &pepsdk.Events{URL: u, Tenant: env("ZTOP_TENANT", "default"), PepID: env("ZTOP_PEP_ID", "pep-caller-sdk-go"), HTTP: hc,
			SkipOnline: env("ZTOP_EVENTS_SKIP_ONLINE", "true") == "true"}
	}
	exit := func(code int) {
		if cfg.Events != nil { // send the last events before the process ends
			fctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			cfg.Events.Flush(fctx)
			cancel()
		}
		os.Exit(code)
	}
	c, err := pepsdk.New(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		exit(1)
	}
	ctx := context.Background()
	// PEP Agent의 로컬 명령 경로: Agent가 F5 reevaluate(위험 상승 등)를 받으면 SDK가 그 사용자의 캐시를 비우고
	// context_revision을 기억한 뒤 여기 콜백을 부른다. PDP에 직접 붙거나 Agent가 없으면 다시 시도만 한다.
	go func() {
		_ = c.Listen(ctx, pepsdk.ListenConfig{Agent: base, App: "pep-caller-sdk-go",
			OnReevaluate: func(_ context.Context, cmd pepsdk.Command) {
				fmt.Printf("   (Agent 알림: %s %s/%s 다시 판단, context_revision %d → 캐시 비움)\n", cmd.Type, cmd.TargetType, cmd.TargetID, cmd.ContextRevision())
			}})
	}()
	ask := func(t, g string) pepsdk.Decision {
		d, err := c.Evaluate(ctx, request(t, g))
		if err != nil {
			fmt.Fprintln(os.Stderr, "판단 요청 실패:", err)
			exit(1)
		}
		return d
	}
	fmt.Println("K-ZTOP 호출 샘플 - P2 PEP SDK (Go)")
	fmt.Printf("① 인증: 사용자 %s 의 ID 토큰을 판단 요청에 넣습니다\n", subOf(tok))
	fmt.Println("② 권한 확인 (의무는 앱이 집행)")
	tokS := tok // ③에서 민감(S)을 다시 물을 토큰: 추가 인증으로 열렸으면 더 강한 토큰
	for _, g := range []struct{ grade, label string }{{"O", "공개(O)"}, {"S", "민감(S)"}, {"C", "기밀(C)"}} {
		d := ask(tok, g.grade)
		if show(ctx, g.label, d) {
			continue
		}
		if _, step := pepsdk.StepUp(d); step && strong != "" {
			fmt.Println("   → 더 강한 인증으로 다시 로그인한 토큰으로 다시 묻습니다")
			if show(ctx, g.label, ask(strong, g.grade)) && g.grade == "S" {
				tokS = strong
			}
		}
	}
	wait, _ := strconv.Atoi(env("ZTOP_WAIT", "60"))
	first := ask(tokS, "S")
	fmt.Printf("③ 차단: 같은 요청(민감 S)을 1초마다 다시 묻습니다(최대 %d초). 허용은 ttl 동안 캐시에서 답합니다\n", wait)
	if !first.Decision {
		fmt.Println("   민감(S)이 처음부터 허용되지 않아 차단을 볼 수 없습니다(기기 id ZTOP_DEVICE_ID·인증 수준 확인)")
		exit(4)
	}
	for i := 0; i < wait; i++ {
		d := ask(tokS, "S")
		if !d.Decision {
			show(ctx, "민감(S)", d)
			exit(0)
		}
		// 캐시는 위의 Listen이 Agent 알림으로 비운다. 시험용 가짜 플랫폼에는 그 경로가 없어 3초마다 비운다.
		if os.Getenv("ZTOP_FAKE") == "1" && i%3 == 2 {
			c.Invalidate("user", subOf(tok))
		}
		time.Sleep(time.Second)
	}
	fmt.Println("   제한 시간 안에 차단되지 않았습니다")
	exit(3)
}

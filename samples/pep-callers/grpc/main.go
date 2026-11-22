// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: PEP caller sample that asks the PEP Agent gRPC AccessService for authentication, authorization and blocking.

// P7 gRPC (F1 gRPC 프로파일 ztop.access.v1.AccessService) - 내부 서비스 사이 호출용. PEP Agent의 gRPC 창구에 묻는다.
// 세 기능을 한 흐름으로: ① 인증(ID 토큰을 subject.properties.id_token에) ② 권한 확인 ③ 차단.
//
//	ZTOP_GRPC_ADDR=127.0.0.1:8281 ZTOP_TENANT=default ZTOP_ID_TOKEN=… go run ./grpc
//
// 같은 서버의 PEP Agent(루프백)에 붙으므로 TLS를 쓰지 않는다. 다른 서버의 PDP에 붙을 때는 PEP 인증서로 mTLS.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	accessv1 "github.com/k-ztop/spec/gen/go/ztop/access/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/structpb"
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

// stepUp reports whether the decision asks for a stronger sign-in (obligation step_up).
func stepUp(d *accessv1.EvaluateResponse) bool {
	for _, o := range d.GetContext().GetObligations() {
		if o.Type == "step_up" {
			return true
		}
	}
	return false
}

func show(label string, d *accessv1.EvaluateResponse) {
	var obl []string
	for _, o := range d.GetContext().GetObligations() {
		if o.Type == "step_up" {
			p := o.GetParams().AsMap()
			fmt.Printf("   %s → 추가 인증 필요: %v (%v초 안 인증)\n", label, p["acr_values"], p["max_age"])
			return
		}
		obl = append(obl, o.Type)
	}
	switch {
	case d.Decision && len(obl) > 0:
		fmt.Printf("   %s → 허용 (의무: %s)\n", label, strings.Join(obl, ", "))
	case d.Decision:
		fmt.Printf("   %s → 허용\n", label)
	default:
		fmt.Printf("   %s → 거부 %s\n", label, strings.Join(d.GetContext().GetReasonCodes(), ","))
	}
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
	tok, strong := os.Getenv("ZTOP_ID_TOKEN"), os.Getenv("ZTOP_ID_TOKEN_STEPUP")
	if os.Getenv("ZTOP_FAKE") == "1" {
		base := strings.TrimRight(env("ZTOP_PEP_URL", "http://127.0.0.1:8280"), "/")
		tok, strong = fakeToken(base, "u-1024", "loa2"), fakeToken(base, "u-1024", "loa3")
	}
	if tok == "" {
		fmt.Fprintln(os.Stderr, "ZTOP_ID_TOKEN (통합 로그인 ID 토큰)이 필요합니다")
		os.Exit(2)
	}
	cc, err := grpc.NewClient(env("ZTOP_GRPC_ADDR", "127.0.0.1:8281"), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer cc.Close()
	client := accessv1.NewAccessServiceClient(cc)
	ask := func(t, g string) *accessv1.EvaluateResponse {
		sp := map[string]any{"id_token": t}
		if dev := os.Getenv("ZTOP_DEVICE_ID"); dev != "" { // 실제 설치: 민감·기밀은 기기 상태를 본다(없으면 DENY_DEVICE)
			sp["device_id"] = dev
		}
		props, _ := structpb.NewStruct(sp)
		rp, _ := structpb.NewStruct(map[string]any{"n2sf_grade": g})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ctx = metadata.AppendToOutgoingContext(ctx, "ztop-tenant", env("ZTOP_TENANT", "default"))
		d, err := client.Evaluate(ctx, &accessv1.EvaluateRequest{
			Subject:  &accessv1.Subject{Type: "user", Id: subOf(t), Properties: props},
			Resource: &accessv1.Resource{Type: "web_page", Id: env("ZTOP_RESOURCE_PREFIX", "/demo/pages/") + g, Properties: rp},
			Action:   &accessv1.Action{Name: "read"},
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "판단 요청 실패:", err)
			os.Exit(1)
		}
		return d
	}
	fmt.Println("K-ZTOP 호출 샘플 - P7 gRPC AccessService (Go)")
	fmt.Printf("① 인증: 사용자 %s 의 ID 토큰을 판단 요청에 넣습니다\n", subOf(tok))
	fmt.Println("② 권한 확인")
	tokS := tok // ③에서 민감(S)을 다시 물을 토큰: 추가 인증으로 열렸으면 더 강한 토큰
	for _, g := range []struct{ grade, label string }{{"O", "공개(O)"}, {"S", "민감(S)"}, {"C", "기밀(C)"}} {
		d := ask(tok, g.grade)
		show(g.label, d)
		if !d.Decision && stepUp(d) && strong != "" {
			fmt.Println("   → 더 강한 인증으로 다시 로그인한 토큰으로 다시 묻습니다")
			again := ask(strong, g.grade)
			show(g.label, again)
			if g.grade == "S" && again.Decision {
				tokS = strong
			}
		}
	}
	wait, _ := strconv.Atoi(env("ZTOP_WAIT", "60"))
	first := ask(tokS, "S")
	fmt.Printf("③ 차단: 같은 요청(민감 S)을 1초마다 다시 묻습니다(최대 %d초). 위험 신호가 오면 막힙니다\n", wait)
	if !first.Decision {
		fmt.Println("   민감(S)이 처음부터 허용되지 않아 차단을 볼 수 없습니다(기기 id ZTOP_DEVICE_ID·인증 수준 확인)")
		os.Exit(4)
	}
	for i := 0; i < wait; i++ {
		d := ask(tokS, "S")
		if !d.Decision {
			show("민감(S)", d)
			return
		}
		time.Sleep(time.Second)
	}
	fmt.Println("   제한 시간 안에 차단되지 않았습니다")
	os.Exit(3)
}

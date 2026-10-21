// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: PEP caller sample in Go that sends AuthZEN evaluation requests to the PEP Agent.

// P1 REST 직접 호출 (Go, 표준 라이브러리만) - AuthZEN 1.0 POST /access/v1/evaluation 을 PEP Agent에 보낸다.
// 세 기능을 한 흐름으로: ① 인증(ID 토큰을 넘김, 부족하면 추가 인증) ② 권한 확인(공개·민감·기밀) ③ 차단(위험 신호 뒤 같은 요청이 막힘).
//
//	ZTOP_PEP_URL=http://127.0.0.1:8280 ZTOP_ID_TOKEN=… ZTOP_ID_TOKEN_STEPUP=… ZTOP_DEVICE_ID=… go run ./rest/go
//
// 실제 설치에서는 PDP가 토큰을 검증한다(주체 토큰, subject.properties.id_token). 시험용 가짜 플랫폼은
// ZTOP_FAKE=1 이면 /fake/token 에서 토큰을 받는다.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

type decision struct {
	Decision bool `json:"decision"`
	Context  struct {
		DecisionID  string   `json:"decision_id"`
		ReasonCodes []string `json:"reason_codes"`
		Obligations []struct {
			Type   string         `json:"type"`
			Params map[string]any `json:"params"`
		} `json:"obligations"`
	} `json:"context"`
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

var pep = strings.TrimRight(env("ZTOP_PEP_URL", "http://127.0.0.1:8280"), "/")

// subOf reads sub from the token payload only to fill subject.id; the PDP verifies the token.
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

func evaluate(token, grade string) (decision, error) {
	props := map[string]any{"id_token": token}
	if dev := os.Getenv("ZTOP_DEVICE_ID"); dev != "" { // 실제 설치: 민감·기밀은 기기 상태를 본다(없으면 DENY_DEVICE)
		props["device_id"] = dev
	}
	body, _ := json.Marshal(map[string]any{
		"subject":  map[string]any{"type": "user", "id": subOf(token), "properties": props},
		"resource": map[string]any{"type": "web_page", "id": env("ZTOP_RESOURCE_PREFIX", "/demo/pages/") + grade, "properties": map[string]any{"n2sf_grade": grade}},
		"action":   map[string]any{"name": "read"},
	})
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, pep+"/access/v1/evaluation", bytes.NewReader(body))
	if err != nil {
		return decision{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return decision{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return decision{}, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	var d decision
	return d, json.NewDecoder(res.Body).Decode(&d)
}

// stepUp reports whether the decision asks for a stronger sign-in (obligation step_up).
func stepUp(d decision) bool {
	for _, o := range d.Context.Obligations {
		if o.Type == "step_up" {
			return true
		}
	}
	return false
}

func show(label string, d decision) {
	var obl []string
	stepUp := ""
	for _, o := range d.Context.Obligations {
		if o.Type == "step_up" {
			stepUp = fmt.Sprintf("%v (%v초 안 인증)", o.Params["acr_values"], o.Params["max_age"])
			continue
		}
		obl = append(obl, o.Type)
	}
	switch {
	case d.Decision && len(obl) > 0:
		fmt.Printf("   %s → 허용 (의무: %s)\n", label, strings.Join(obl, ", "))
	case d.Decision:
		fmt.Printf("   %s → 허용\n", label)
	case stepUp != "":
		fmt.Printf("   %s → 추가 인증 필요: %s\n", label, stepUp)
	default:
		fmt.Printf("   %s → 거부 %s\n", label, strings.Join(d.Context.ReasonCodes, ","))
	}
}

func fakeToken(sub, acr string) string {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, pep+"/fake/token?sub="+sub+"&acr="+acr, nil)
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
		tok, strong = fakeToken("u-1024", "loa2"), fakeToken("u-1024", "loa3")
	}
	if tok == "" {
		fmt.Fprintln(os.Stderr, "ZTOP_ID_TOKEN (통합 로그인 ID 토큰)이 필요합니다")
		os.Exit(2)
	}
	must := func(d decision, err error) decision {
		if err != nil {
			fmt.Fprintln(os.Stderr, "판단 요청 실패:", err)
			os.Exit(1)
		}
		return d
	}
	fmt.Println("K-ZTOP 호출 샘플 - P1 REST 직접 호출 (Go)")
	fmt.Printf("① 인증: 사용자 %s 의 ID 토큰을 판단 요청에 넣습니다\n", subOf(tok))
	fmt.Println("② 권한 확인")
	tokS := tok // ③에서 민감(S)을 다시 물을 토큰: 추가 인증으로 열렸으면 더 강한 토큰
	for _, g := range []struct{ grade, label string }{{"O", "공개(O)"}, {"S", "민감(S)"}, {"C", "기밀(C)"}} {
		d := must(evaluate(tok, g.grade))
		show(g.label, d)
		if !d.Decision && stepUp(d) && strong != "" {
			fmt.Println("   → 더 강한 인증으로 다시 로그인한 토큰으로 다시 묻습니다")
			again := must(evaluate(strong, g.grade))
			show(g.label, again)
			if g.grade == "S" && again.Decision {
				tokS = strong
			}
		}
	}
	wait, _ := strconv.Atoi(env("ZTOP_WAIT", "60"))
	first := must(evaluate(tokS, "S"))
	fmt.Printf("③ 차단: 같은 요청(민감 S)을 1초마다 다시 묻습니다(최대 %d초). 위험 신호가 오면 막힙니다\n", wait)
	if !first.Decision {
		fmt.Println("   민감(S)이 처음부터 허용되지 않아 차단을 볼 수 없습니다(기기 id ZTOP_DEVICE_ID·인증 수준 확인)")
		os.Exit(4)
	}
	for i := 0; i < wait; i++ {
		d := must(evaluate(tokS, "S"))
		if !d.Decision {
			show("민감(S)", d)
			return
		}
		time.Sleep(time.Second)
	}
	fmt.Println("   제한 시간 안에 차단되지 않았습니다")
	os.Exit(3)
}

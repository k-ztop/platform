// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Tests for the fake platform demo policy, incidents and intake.

package fake

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	accessv1 "github.com/k-ztop/spec/gen/go/ztop/access/v1"
	"github.com/twmb/franz-go/pkg/kfake"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/structpb"
)

func req(sub, acr, grade string) Request {
	return Request{Subject: Entity{Type: "user", ID: sub, Properties: map[string]any{"id_token": Token(sub, acr)}},
		Resource: Entity{Type: "web_page", ID: "/demo/pages/" + grade, Properties: map[string]any{"n2sf_grade": grade}}, Action: Action{Name: "read"}}
}

func outcome(d Decision) string {
	if d.Decision {
		return d.Context.Result
	}
	return strings.Join(d.Context.ReasonCodes, ",")
}

func TestDemoPolicyAndIncidents(t *testing.T) {
	p := New()
	for g, want := range map[string]string{"O": "permit", "S": "permit_conditional", "C": "STEP_UP_REQUIRED"} {
		if got := outcome(p.Decide(req("u-1", "loa2", g))); got != want {
			t.Errorf("%s: %s, want %s", g, got, want)
		}
	}
	if got := outcome(p.Decide(req("u-1", "loa3", "C"))); got != "permit_conditional" {
		t.Errorf("C at loa3: %s", got)
	}
	rec := func(inc string) { e, _ := FromRecord("t", Record{Incident: inc, User: "u-1"}); _ = p.Accept(e) }
	for i := 0; i < 4; i++ {
		rec("login_failure")
	}
	if got := outcome(p.Decide(req("u-1", "loa2", "S"))); got != "permit_conditional" {
		t.Fatalf("4 failures must not step up yet: %s", got)
	}
	rec("login_failure")
	if got := outcome(p.Decide(req("u-1", "loa2", "S"))); got != "STEP_UP_REQUIRED" {
		t.Fatalf("5 failures → step-up: %s", got)
	}
	rec("av_off")
	if got := outcome(p.Decide(req("u-1", "loa3", "S"))); got != "DENY_DEVICE" {
		t.Fatalf("av_off → DENY_DEVICE: %s", got)
	}
	if got := outcome(p.Decide(req("u-1", "loa3", "O"))); got != "permit" {
		t.Fatalf("bad device still opens O: %s", got)
	}
	rec("risky_ip")
	if got := outcome(p.Decide(req("u-1", "loa3", "O"))); got != "DENY_BLOCKED" {
		t.Fatalf("risky_ip → DENY_BLOCKED: %s", got)
	}
	if got := outcome(p.Decide(req("u-2", "loa2", "O"))); got != "permit" {
		t.Fatalf("others untouched: %s", got)
	}
	e, _ := FromRecord("t", Record{ID: "x", Incident: "risky_ip", User: "u-3"})
	_ = p.Accept(e)
	if err := p.Accept(e); Reason(err) != "duplicate" {
		t.Fatalf("same source+id is a duplicate: %v", err)
	}
}

// reply is what post keeps of a response after it closed the body.
type reply struct {
	StatusCode int
	Header     http.Header
}

func post(t *testing.T, url, ctype string, body []byte, hdr map[string]string) (reply, map[string]any) {
	t.Helper()
	r, _ := http.NewRequestWithContext(t.Context(), "POST", url, bytes.NewReader(body))
	r.Header.Set("Content-Type", ctype)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var m map[string]any
	_ = json.NewDecoder(res.Body).Decode(&m)
	return reply{StatusCode: res.StatusCode, Header: res.Header}, m
}

func TestHTTPWindows(t *testing.T) {
	p := New()
	s := httptest.NewServer(p.Handler())
	defer s.Close()
	b, _ := json.Marshal(req("u-1", "loa2", "C"))
	if _, m := post(t, s.URL+"/access/v1/evaluation", "application/json", b, nil); m["decision"] != false {
		t.Fatalf("AuthZEN C at loa2: %v", m)
	}
	// OPA Data API: AuthZEN input, HTTP input, boolean path
	in, _ := json.Marshal(map[string]any{"input": req("u-1", "loa2", "S")})
	if _, m := post(t, s.URL+"/v1/data/ztop/authz", "application/json", in, nil); m["result"].(map[string]any)["allow"] != true {
		t.Fatalf("OPA AuthZEN input: %v", m)
	}
	hin, _ := json.Marshal(map[string]any{"input": map[string]any{"attributes": map[string]any{"request": map[string]any{"http": map[string]any{
		"method": "GET", "path": "/pages/C", "headers": map[string]any{"authorization": "Bearer " + Token("u-1", "loa2")}}}}}})
	if _, m := post(t, s.URL+"/v1/data/ztop/authz", "application/json", hin, nil); m["result"].(map[string]any)["http_status"] != 401.0 {
		t.Fatalf("OPA Envoy-plugin input: %v", m)
	}
	if _, m := post(t, s.URL+"/v1/data/ztop/allow", "application/json", in, nil); m["result"] != true {
		t.Fatalf("OPA boolean: %v", m)
	}
	if res, _ := post(t, s.URL+"/v1/data/ztop/allow", "application/json", []byte(`{}`), nil); res.StatusCode != 400 {
		t.Fatalf("OPA without input: %d", res.StatusCode)
	}
	// auth_request
	ar := func(uri, acr string) reply {
		r, _ := http.NewRequestWithContext(t.Context(), "GET", s.URL+"/auth_request", nil)
		r.Header.Set("X-Original-URI", uri)
		r.Header.Set("X-Original-Method", "GET")
		r.Header.Set("Authorization", "Bearer "+Token("u-1", acr))
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return reply{StatusCode: res.StatusCode, Header: res.Header}
	}
	if res := ar("/pages/S?x=1", "loa2"); res.StatusCode != 204 || res.Header.Get("x-ztop-obligations") != "mask" {
		t.Fatalf("auth_request S: %d %v", res.StatusCode, res.Header)
	}
	if res := ar("/pages/C", "loa2"); res.StatusCode != 401 || !strings.Contains(res.Header.Get("WWW-Authenticate"), `acr_values="loa3"`) {
		t.Fatalf("auth_request C: %d %v", res.StatusCode, res.Header)
	}
}

func TestIntakeFormats(t *testing.T) {
	p := New()
	s := httptest.NewServer(p.Handler())
	defer s.Close()
	// I2 REST: records + one bad
	body := `[{"incident":"login_failure","user":"u-1"},{"incident":"nope","user":"u-1"},{"incident":"av_off"}]`
	if _, m := post(t, s.URL+"/pip/v1/sources/siem-a/events", "application/json", []byte(body), nil); m["stored"] != 1.0 || m["dropped"] != 2.0 {
		t.Fatalf("REST events: %v", m)
	}
	// I3 bulk gzip, idempotent resend
	var nd bytes.Buffer
	for i := 0; i < 1000; i++ {
		fmt.Fprintf(&nd, "{\"incident\":\"login_failure\",\"user\":\"u-%d\"}\n", i)
	}
	nd.WriteString("not json\n")
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(nd.Bytes())
	_ = zw.Close()
	h := map[string]string{"Content-Encoding": "gzip", "Idempotency-Key": "batch-1"}
	_, m := post(t, s.URL+"/pip/v1/sources/siem-a/bulk", "application/x-ndjson", gz.Bytes(), h)
	if c := m["counts"].(map[string]any); c["stored"] != 1000.0 || c["invalid"] != 1.0 {
		t.Fatalf("bulk: %v", c)
	}
	before := len(p.Events())
	if res2, m2 := post(t, s.URL+"/pip/v1/sources/siem-a/bulk", "application/x-ndjson", gz.Bytes(), h); res2.Header.Get("Idempotent-Replayed") != "true" || m2["counts"].(map[string]any)["stored"] != 1000.0 || len(p.Events()) != before {
		t.Fatal("resend of the same batch must not add events")
	}
	// syslog: CEF and JSON (with BOM), octet counting and newline framing
	l, _ := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	go func() { _ = p.ServeSyslog(l, "syslog") }()
	c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cef := "<134>1 2026-10-18T10:00:00Z siem sample - - - CEF:0|Example|SIEM|1|risky_ip|Risky IP|8|suser=u-9 src=203.0.113.7"
	js := "<134>1 2026-10-18T10:00:00Z siem sample - - [x@32473 a=\"b\"] \ufeff{\"incident\":\"av_off\",\"user\":\"u-8\"}"
	fmt.Fprintf(c, "%d %s", len(cef), cef)
	fmt.Fprintf(c, "%s\n", js)
	_ = c.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && (outcome(p.Decide(req("u-9", "loa2", "O"))) != "DENY_BLOCKED" || outcome(p.Decide(req("u-8", "loa3", "S"))) != "DENY_DEVICE") {
		time.Sleep(20 * time.Millisecond)
	}
	if outcome(p.Decide(req("u-9", "loa2", "O"))) != "DENY_BLOCKED" || outcome(p.Decide(req("u-8", "loa3", "S"))) != "DENY_DEVICE" {
		t.Fatal("syslog CEF/JSON not applied")
	}
}

func TestGRPC(t *testing.T) {
	p := New()
	l, _ := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	go func() { _ = p.ServeGRPC(l) }()
	cc, err := grpc.NewClient(l.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	props, _ := structpb.NewStruct(map[string]any{"id_token": Token("u-1", "loa2")})
	rp, _ := structpb.NewStruct(map[string]any{"n2sf_grade": "C"})
	res, err := accessv1.NewAccessServiceClient(cc).Evaluate(context.Background(), &accessv1.EvaluateRequest{
		Subject: &accessv1.Subject{Type: "user", Id: "u-1", Properties: props}, Resource: &accessv1.Resource{Type: "web_page", Id: "/pages/C", Properties: rp}, Action: &accessv1.Action{Name: "read"}})
	if err != nil || res.Decision || res.Context.Obligations[0].Type != "step_up" || res.Context.Obligations[0].Params.AsMap()["acr_values"] != "loa3" {
		t.Fatalf("gRPC: %v %v", res, err)
	}
}

func TestKafka(t *testing.T) {
	c, err := kfake.NewCluster(kfake.NumBrokers(1), kfake.SeedTopics(1, "ztop-siem"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	p := New()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = p.ConsumeKafka(ctx, c.ListenAddrs(), "ztop-siem", "g") }()
	prod, err := kgo.NewClient(kgo.SeedBrokers(c.ListenAddrs()...))
	if err != nil {
		t.Fatal(err)
	}
	defer prod.Close()
	if err := prod.ProduceSync(ctx, &kgo.Record{Topic: "ztop-siem", Key: []byte("u-5"), Value: []byte(`{"incident":"risky_ip","user":"u-5"}`)}).FirstErr(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && outcome(p.Decide(req("u-5", "loa2", "O"))) != "DENY_BLOCKED" {
		time.Sleep(50 * time.Millisecond)
	}
	if got := outcome(p.Decide(req("u-5", "loa2", "O"))); got != "DENY_BLOCKED" {
		t.Fatalf("kafka record not applied: %s", got)
	}
}

// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-20
// Purpose: Tests of the fake F5 provider and the resource registry of the fake platform.

package fake

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestF5RegisterCommandsAck(t *testing.T) {
	p := New()
	srv := httptest.NewServer(p.Handler())
	defer srv.Close()
	code, body, err := fetch(t.Context(), "POST", srv.URL+"/pep/v1/registrations", `{"pep_type":"gateway"}`)
	if err != nil || code != 201 {
		t.Fatalf("register: %v %d %s", err, code, body)
	}
	var w struct {
		PepID  string         `json:"pep_id"`
		Config map[string]any `json:"config"`
	}
	_ = json.Unmarshal(body, &w)
	if w.PepID != "pep-gateway-01" || w.Config["failsafe"] != "deny" {
		t.Fatalf("welcome %+v", w)
	}
	// a long poll wakes up when a SIEM incident queues a reevaluate
	done := make(chan []Command, 1)
	go func() {
		_, body, err := fetch(context.Background(), "GET", srv.URL+"/pep/v1/peps/"+w.PepID+"/commands?wait=10&after_seq=0", "")
		if err != nil {
			done <- nil
			return
		}
		var b struct{ Commands []Command }
		_ = json.Unmarshal(body, &b)
		done <- b.Commands
	}()
	time.Sleep(100 * time.Millisecond)
	ev, _ := FromRecord("sources/siem-example", Record{Incident: "risky_ip", User: "u-1"})
	if err := p.Accept(ev); err != nil {
		t.Fatal(err)
	}
	var cmds []Command
	select {
	case cmds = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("long poll did not wake up")
	}
	if len(cmds) != 1 || cmds[0].Type != "reevaluate" || cmds[0].Target != (Target{Type: "user", ID: "u-1"}) || cmds[0].CommandSeq < time.Now().Add(-time.Minute).UnixMicro() {
		t.Fatalf("commands %+v", cmds)
	}
	code, _, _ = fetch(t.Context(), "POST", srv.URL+"/pep/v1/peps/"+w.PepID+"/commands/"+cmds[0].CommandID+"/ack", `{"result":"applied"}`)
	if code != 204 {
		t.Fatalf("ack %d", code)
	}
	// nothing new after that seq: an empty answer when wait is 0
	_, body, _ = fetch(t.Context(), "GET", srv.URL+"/pep/v1/peps/"+w.PepID+"/commands?wait=0&after_seq="+strconv.FormatInt(cmds[0].CommandSeq, 10), "")
	var empty struct{ Commands []Command }
	_ = json.Unmarshal(body, &empty)
	if len(empty.Commands) != 0 {
		t.Fatalf("after the last seq: %+v", empty)
	}
	peps := p.F5.PEPs()
	if len(peps) != 1 || len(peps[0].Acks) != 1 || peps[0].Acks[0].Result != "applied" {
		t.Fatalf("peps %+v", peps)
	}
	// manual command, and a PEP the fake does not know (agent restarted with its saved pep_id) is taken in
	code, _, _ = fetch(t.Context(), "POST", srv.URL+"/fake/commands", `{"type":"revoke_session","target":{"type":"session","id":"s-1"}}`)
	if code != 202 {
		t.Fatalf("manual command %d", code)
	}
	code, _, _ = fetch(t.Context(), "POST", srv.URL+"/pep/v1/peps/pep-app-07/status", `{}`)
	if code != 204 || len(p.F5.PEPs()) != 2 {
		t.Fatalf("unknown pep status %d, peps %d", code, len(p.F5.PEPs()))
	}
	code, _, _ = fetch(t.Context(), "POST", srv.URL+"/fake/commands", `{"type":"reevaluate"}`)
	if code != 400 {
		t.Fatalf("bad manual command %d", code)
	}
}

// fetch sends one request (a JSON body when body is not empty) and returns the status and the body,
// closed. A failed request gives status 0.
func fetch(ctx context.Context, method, url, body string) (int, []byte, error) {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return 0, nil, err
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	return res.StatusCode, b, err
}

func TestNoPEPNoCommand(t *testing.T) {
	p := New()
	if id := p.F5.Send("reevaluate", Target{Type: "user", ID: "u-1"}, nil, "x"); id != "" {
		t.Fatalf("queued without PEP: %s", id)
	}
	srv := httptest.NewServer(p.Handler())
	defer srv.Close()
	code, _, _ := fetch(t.Context(), "POST", srv.URL+"/fake/commands", `{"type":"reevaluate","target":{"type":"user","id":"u-1"}}`)
	if code != 409 {
		t.Fatalf("without PEP %d", code)
	}
}

func TestResourceRegistry(t *testing.T) {
	p := New()
	p.SetResources([]Resource{
		{ID: "default:lab-ssh", Grade: "S", Obligations: []Obligation{{Type: "record"}, {Type: "clipboard_block"}}},
		{Name: "운영 DB", Grade: "C"},
	})
	sub := Entity{Type: "user", ID: "u-1", Properties: map[string]any{"acr": "loa2"}}
	d := p.Decide(Request{Subject: sub, Resource: Entity{Type: "server", ID: "default:lab-ssh"}, Action: Action{Name: "connect"}})
	if !d.Decision || len(d.Context.Obligations) != 2 || d.Context.Obligations[0].Type != "record" {
		t.Fatalf("registered S server: %+v", d)
	}
	d = p.Decide(Request{Subject: sub, Resource: Entity{Type: "server", ID: "x:9", Properties: map[string]any{"name": "운영 DB"}}, Action: Action{Name: "connect"}})
	if _, _, ok := d.StepUp(); !ok {
		t.Fatalf("registered C server by name should need step-up: %+v", d)
	}
	d = p.Decide(Request{Subject: sub, Resource: Entity{Type: "server", ID: "default:other"}, Action: Action{Name: "connect"}})
	if !d.Decision || len(d.Context.Obligations) != 0 {
		t.Fatalf("unregistered resource is O: %+v", d)
	}
}

// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-20
// Purpose: Tests of the fake F5 provider and the resource registry of the fake platform.

package fake

import (
	"encoding/json"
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
	res, err := http.Post(srv.URL+"/pep/v1/registrations", "application/json", strings.NewReader(`{"pep_type":"gateway"}`))
	if err != nil || res.StatusCode != 201 {
		t.Fatalf("register: %v %v", err, res)
	}
	var w struct {
		PepID  string         `json:"pep_id"`
		Config map[string]any `json:"config"`
	}
	_ = json.NewDecoder(res.Body).Decode(&w)
	if w.PepID != "pep-gateway-01" || w.Config["failsafe"] != "deny" {
		t.Fatalf("welcome %+v", w)
	}
	// a long poll wakes up when a SIEM incident queues a reevaluate
	done := make(chan []Command, 1)
	go func() {
		res, err := http.Get(srv.URL + "/pep/v1/peps/" + w.PepID + "/commands?wait=10&after_seq=0")
		if err != nil {
			done <- nil
			return
		}
		var b struct{ Commands []Command }
		_ = json.NewDecoder(res.Body).Decode(&b)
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
	res, _ = http.Post(srv.URL+"/pep/v1/peps/"+w.PepID+"/commands/"+cmds[0].CommandID+"/ack", "application/json", strings.NewReader(`{"result":"applied"}`))
	if res.StatusCode != 204 {
		t.Fatalf("ack %d", res.StatusCode)
	}
	// nothing new after that seq: an empty answer when wait is 0
	res, _ = http.Get(srv.URL + "/pep/v1/peps/" + w.PepID + "/commands?wait=0&after_seq=" + strconv.FormatInt(cmds[0].CommandSeq, 10))
	var empty struct{ Commands []Command }
	_ = json.NewDecoder(res.Body).Decode(&empty)
	if len(empty.Commands) != 0 {
		t.Fatalf("after the last seq: %+v", empty)
	}
	peps := p.F5.PEPs()
	if len(peps) != 1 || len(peps[0].Acks) != 1 || peps[0].Acks[0].Result != "applied" {
		t.Fatalf("peps %+v", peps)
	}
	// manual command, and a PEP the fake does not know (agent restarted with its saved pep_id) is taken in
	res, _ = http.Post(srv.URL+"/fake/commands", "application/json", strings.NewReader(`{"type":"revoke_session","target":{"type":"session","id":"s-1"}}`))
	if res.StatusCode != 202 {
		t.Fatalf("manual command %d", res.StatusCode)
	}
	res, _ = http.Post(srv.URL+"/pep/v1/peps/pep-app-07/status", "application/json", strings.NewReader(`{}`))
	if res.StatusCode != 204 || len(p.F5.PEPs()) != 2 {
		t.Fatalf("unknown pep status %d, peps %d", res.StatusCode, len(p.F5.PEPs()))
	}
	res, _ = http.Post(srv.URL+"/fake/commands", "application/json", strings.NewReader(`{"type":"reevaluate"}`))
	if res.StatusCode != 400 {
		t.Fatalf("bad manual command %d", res.StatusCode)
	}
}

func TestNoPEPNoCommand(t *testing.T) {
	p := New()
	if id := p.F5.Send("reevaluate", Target{Type: "user", ID: "u-1"}, nil, "x"); id != "" {
		t.Fatalf("queued without PEP: %s", id)
	}
	srv := httptest.NewServer(p.Handler())
	defer srv.Close()
	res, _ := http.Post(srv.URL+"/fake/commands", "application/json", strings.NewReader(`{"type":"reevaluate","target":{"type":"user","id":"u-1"}}`))
	if res.StatusCode != 409 {
		t.Fatalf("without PEP %d", res.StatusCode)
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

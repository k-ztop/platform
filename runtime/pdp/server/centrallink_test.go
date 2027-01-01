// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-12-25
// Purpose: Tests for decisions while the PDP is cut off from the centre: C and S denied, O decided on the local bundle.

package server_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/k-ztop/platform/runtime/pdp/server"
	"github.com/k-ztop/platform/runtime/toolchain/policy"
	"github.com/k-ztop/platform/testkit/fixtures"
)

// linkPDP is a PDP with the conformance fixture and a central link on a clock the test moves.
type linkPDP struct {
	srv  *server.Server
	link *server.CentralLink
	url  string
	now  time.Time
}

func newLinkPDP(t *testing.T, link *server.CentralLink) *linkPDP {
	t.Helper()
	p := &linkPDP{link: link, now: time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)}
	link.Now = func() time.Time { return p.now }
	peps := server.NewPepRegistry()
	b, _ := json.Marshal(fixtures.Peps())
	if err := peps.Set(b); err != nil {
		t.Fatal(err)
	}
	p.srv = server.New(server.Config{Tenant: fixtures.Tenant, Insecure: true, Peps: peps, PIP: newSeedPIP(), CentralLink: link})
	p.srv.SetClock(func() time.Time { return p.now })
	content, _ := json.Marshal(fixtures.BundleContent())
	bundle, err := policy.Load(context.Background(), fixtures.Revision, content)
	if err != nil {
		t.Fatal(err)
	}
	p.srv.SetBundle(bundle)
	ts := httptest.NewServer(p.srv)
	t.Cleanup(ts.Close)
	p.url = ts.URL
	return p
}

type linkDecision struct {
	Decision bool `json:"decision"`
	Context  struct {
		ReasonCodes   []string         `json:"reason_codes"`
		Obligations   []map[string]any `json:"obligations"`
		DecisionToken string           `json:"decision_token"`
		TTL           int              `json:"ttl"`
	} `json:"context"`
}

func postJSON(t *testing.T, url string, body []byte) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func (p *linkPDP) ask(t *testing.T, c fixtures.Case) linkDecision {
	t.Helper()
	body, _ := json.Marshal(fixtures.Request(c.Subject, c.Resource, c.Action, c.Trusted))
	res := postJSON(t, p.url+"/access/v1/evaluation", body)
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("%s: status %d", c.Name, res.StatusCode)
	}
	var d linkDecision
	if err := json.NewDecoder(res.Body).Decode(&d); err != nil {
		t.Fatal(err)
	}
	return d
}

// expectAll asks every fixture case. Connected: the fixture's outcome. Cut off: the same for a
// grade O resource (the local bundle decides), a plain deny with DENY_GRADE_DISCONNECTED for C and S.
func (p *linkPDP) expectAll(t *testing.T, cutOff bool) {
	t.Helper()
	for _, c := range fixtures.Expected {
		d := p.ask(t, c)
		grade, _ := fixtures.Resources[c.Resource].Props["n2sf_grade"].(string)
		if cutOff && (grade == "C" || grade == "S") {
			if d.Decision || !slices.Equal(d.Context.ReasonCodes, []string{server.DenyGradeDisconnected}) ||
				len(d.Context.Obligations) != 0 || d.Context.DecisionToken != "" || d.Context.TTL != 0 {
				t.Errorf("cut off, %s (grade %s): got %+v, want a plain deny with %s", c.Name, grade, d, server.DenyGradeDisconnected)
			}
			continue
		}
		if d.Decision != c.Want.Allow || !slices.Contains(d.Context.ReasonCodes, c.Want.Reason) {
			t.Errorf("cut off %v, %s (grade %q): got %v %v, want %v %s", cutOff, c.Name, grade, d.Decision, d.Context.ReasonCodes, c.Want.Allow, c.Want.Reason)
		}
		if slices.Contains(d.Context.ReasonCodes, server.DenyGradeDisconnected) {
			t.Errorf("%s (grade %q): %s on a resource that is not C or S, or while connected", c.Name, grade, server.DenyGradeDisconnected)
		}
	}
}

func TestCentralLinkOffChangesNothing(t *testing.T) {
	var none *server.CentralLink
	if none.Disconnected() {
		t.Fatal("no link configured must never count as cut off")
	}
	none.Report(false) // must not panic
}

// The link goes down After without a contact and comes back with the next one.
func TestDisconnectedGrades(t *testing.T) {
	p := newLinkPDP(t, &server.CentralLink{After: 2 * time.Minute, Log: slog.Default()})

	// no contact yet: cut off (a PDP that never reached the centre must not decide C and S)
	p.expectAll(t, true)

	p.link.Report(true)
	p.expectAll(t, false)

	// failed rounds inside After: still connected
	p.now = p.now.Add(2 * time.Minute)
	p.link.Report(false)
	p.expectAll(t, false)

	// After has passed without a contact
	p.now = p.now.Add(time.Second)
	p.link.Report(false)
	if !p.link.Disconnected() {
		t.Fatal("link still up after the time limit")
	}
	p.expectAll(t, true)

	// the centre answers again
	p.link.Report(true)
	p.expectAll(t, false)
}

// A local PDP without a central link decides only grade O, always.
func TestNoCentralLink(t *testing.T) {
	p := newLinkPDP(t, &server.CentralLink{Never: true})
	p.link.Report(true) // nothing to report to: stays cut off
	p.expectAll(t, true)
	p.now = p.now.Add(1000 * time.Hour)
	p.expectAll(t, true)
}

// Cut off and the local bundle past its validity period and grace time: grade O is denied too
// (DENY_NO_POLICY), C and S stay denied.
func TestDisconnectedAndBundleExpired(t *testing.T) {
	p := newLinkPDP(t, &server.CentralLink{Never: true})
	content, _ := json.Marshal(fixtures.BundleContent())
	bundle, err := policy.Load(context.Background(), fixtures.Revision, content)
	if err != nil {
		t.Fatal(err)
	}
	notAfter := p.now.Add(time.Hour)
	p.srv.SetBundleUntil(bundle, notAfter, notAfter.Add(24*time.Hour))
	public := fixtures.Case{Name: "public read", Subject: "alice", Resource: "public", Action: "read", Trusted: true}
	salary := fixtures.Case{Name: "C file", Subject: "carol", Resource: "salary", Action: "read", Trusted: true}

	// inside the validity period, then inside the grace time: O permitted on the local bundle
	for _, at := range []time.Duration{0, 2 * time.Hour, 24 * time.Hour} {
		p.now = notAfter.Add(-time.Hour).Add(at)
		if d := p.ask(t, public); !d.Decision {
			t.Fatalf("+%s: grade O denied on a usable local bundle: %v", at, d.Context.ReasonCodes)
		}
		if d := p.ask(t, salary); d.Decision || !slices.Contains(d.Context.ReasonCodes, server.DenyGradeDisconnected) {
			t.Fatalf("+%s: grade C: %v %v", at, d.Decision, d.Context.ReasonCodes)
		}
	}
	// grace time over
	p.now = notAfter.Add(24 * time.Hour)
	for _, c := range []fixtures.Case{public, salary} {
		if d := p.ask(t, c); d.Decision || !slices.Equal(d.Context.ReasonCodes, []string{policy.DenyNoPolicy}) {
			t.Fatalf("expired bundle, %s: %v %v, want deny %s", c.Name, d.Decision, d.Context.ReasonCodes, policy.DenyNoPolicy)
		}
	}
}

// The bundle poll is the contact: a round the centre answers keeps the link up, rounds against a
// centre that is gone or serves a bundle that fails its checks do not.
func TestBundlePollDrivesTheLink(t *testing.T) {
	ctx := context.Background()
	s := signer(t)
	bs := newBundle(t, s)
	centre := httptest.NewServer(bs)
	p := newLinkPDP(t, &server.CentralLink{After: time.Minute})
	f := &server.BundleFetcher{Base: centre.URL, PolicySet: fixtures.PolicySet, HTTP: http.DefaultClient,
		Trusted: map[string]*ecdsa.PublicKey{s.Kid: s.Public().(*ecdsa.PublicKey)}, Link: p.link, Log: slog.Default()}

	if err := f.Round(ctx, p.srv); err != nil {
		t.Fatal(err)
	}
	p.expectAll(t, false)
	p.now = p.now.Add(50 * time.Second)
	if err := f.Round(ctx, p.srv); err != nil { // 304: still a contact
		t.Fatal(err)
	}
	p.now = p.now.Add(50 * time.Second)
	p.expectAll(t, false)

	// a bundle that fails its signature check is not a contact
	bs.sigs = []policy.Signature{{Alg: "stub-hs256", Kid: "stub", Sig: "AAAA"}}
	bs.etag = `"changed"`
	p.now = p.now.Add(20 * time.Second)
	if err := f.Round(ctx, p.srv); err == nil {
		t.Fatal("a bundle with a stub signature was taken")
	}
	p.expectAll(t, true)
	if p.srv.Bundle() == nil || p.srv.Bundle().Revision != fixtures.Revision {
		t.Fatal("the installed bundle must stay in use for grade O")
	}

	// the centre is gone
	centre.Close()
	if err := f.Round(ctx, p.srv); err == nil {
		t.Fatal("no error from a closed server")
	}
	p.expectAll(t, true)
}

// A cut-off PDP says so on every answer, permits for grade O included, so a PEP can drop the C and
// S permits it still has cached.
func TestCutOffPDPSaysSoOnEveryAnswer(t *testing.T) {
	p := newLinkPDP(t, &server.CentralLink{After: time.Minute, Log: slog.Default()})
	header := func() string {
		body, _ := json.Marshal(fixtures.Request(fixtures.Expected[0].Subject, fixtures.Expected[0].Resource, fixtures.Expected[0].Action, fixtures.Expected[0].Trusted))
		var got []string
		for _, path := range []string{"/access/v1/evaluation", "/access/v1/evaluations"} {
			in := body
			if path == "/access/v1/evaluations" {
				in = []byte(`{"evaluations":[` + string(body) + `]}`)
			}
			res := postJSON(t, p.url+path, in)
			_ = res.Body.Close()
			if res.StatusCode != http.StatusOK {
				t.Fatalf("%s: status %d", path, res.StatusCode)
			}
			got = append(got, res.Header.Get(server.CentralLinkHeader))
		}
		if got[0] != got[1] {
			t.Fatalf("single %q, batch %q", got[0], got[1])
		}
		return got[0]
	}
	if h := header(); h != "down" {
		t.Fatalf("before the first contact: %q", h)
	}
	p.link.Report(true)
	if h := header(); h != "" {
		t.Fatalf("connected: %q", h)
	}
	p.now = p.now.Add(time.Minute + time.Second)
	if h := header(); h != "down" {
		t.Fatalf("cut off: %q", h)
	}
	if server.DefaultDisconnectAfter != 60*time.Second {
		t.Fatalf("default %s", server.DefaultDisconnectAfter)
	}
}

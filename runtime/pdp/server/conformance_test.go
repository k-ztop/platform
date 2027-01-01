// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Runs the AuthZEN conformance test kit against the PDP server with seeded attributes.

package server_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/k-ztop/platform/runtime/internal/cloudevents"
	"github.com/k-ztop/platform/runtime/internal/idtoken"
	"github.com/k-ztop/platform/runtime/internal/metrics"
	"github.com/k-ztop/platform/runtime/pdp/server"
	"github.com/k-ztop/platform/runtime/toolchain/policy"
	"github.com/k-ztop/platform/testkit/cases"
	"github.com/k-ztop/platform/testkit/fixtures"
	"github.com/k-ztop/platform/testkit/kit"
	modelv1 "github.com/k-ztop/spec/gen/go/model/v1"
)

// seedPIP answers F2 from the testkit fixture.
type seedPIP map[string]map[string]any

func (s seedPIP) Attributes(_ context.Context, et, id string, names []string) (map[string]any, error) {
	out := map[string]any{}
	for _, n := range names {
		if v, ok := s[et+"/"+id][n]; ok {
			out[n] = v
		}
	}
	return out, nil
}

func newSeedPIP() seedPIP {
	s := seedPIP{}
	for _, a := range fixtures.Attributes() {
		k := a.Entity["type"] + "/" + a.Entity["id"]
		if s[k] == nil {
			s[k] = map[string]any{}
		}
		b, _ := json.Marshal(a.Value)
		var v any
		_ = json.Unmarshal(b, &v)
		s[k][a.Name] = v
	}
	return s
}

func cert(t *testing.T, cn string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, isCA bool) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: isCA, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, DNSNames: []string{"127.0.0.1"}}
	parent, pk := tpl, k
	if ca != nil {
		parent, pk = ca, caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &k.PublicKey, pk)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, k, der
}

// startPDP starts the PDP with the fixture over mTLS and returns an Env for the testkit.
func startPDP(t *testing.T) (*kit.Env, *server.Publisher) {
	ca, caKey, _ := cert(t, "testkit CA", nil, nil, true)
	_, pepKey, pepDER := cert(t, fixtures.TrustedPEP, ca, caKey, false)
	_, otherKey, otherDER := cert(t, fixtures.UnknownPEP, ca, caKey, false)
	signer, err := server.NewTokenSigner()
	if err != nil {
		t.Fatal(err)
	}
	peps := server.NewPepRegistry()
	b, _ := json.Marshal(fixtures.Peps())
	if err := peps.Set(b); err != nil {
		t.Fatal(err)
	}
	pub := &server.Publisher{Publisher: cloudevents.New("", fixtures.Tenant, "pdp", "pdp-test", nil, nil)}
	ts := httptest.NewUnstartedServer(http.NotFoundHandler())
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	ts.TLS = &tls.Config{ClientCAs: pool, ClientAuth: tls.VerifyClientCertIfGiven, MinVersion: tls.VersionTLS13}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	srv2 := server.New(server.Config{Tenant: fixtures.Tenant, PublicBase: ts.URL, Signer: signer, Peps: peps,
		PIP: newSeedPIP(), Events: pub, Revocations: &server.MemoryRevocations{}})
	ts.Config.Handler = srv2 // PublicBase is known only after the listener exists
	content, _ := json.Marshal(fixtures.BundleContent())
	bundle, err := policy.Load(context.Background(), fixtures.Revision, content)
	if err != nil {
		t.Fatal(err)
	}
	srv2.SetBundle(bundle)

	client := ts.Client()
	tr := client.Transport.(*http.Transport)
	tr.TLSClientConfig.Certificates = []tls.Certificate{{Certificate: [][]byte{pepDER}, PrivateKey: pepKey}}
	other := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: tr.TLSClientConfig.RootCAs, MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{otherDER}, PrivateKey: otherKey}}}}}
	sum := sha256.Sum256(pepDER)
	env := &kit.Env{Targets: map[string]string{kit.TargetPDP: ts.URL}, HTTP: client, Spec: kit.FindSpec(""),
		Fixture: true, Tenant: fixtures.Tenant, CertThumb: base64.RawURLEncoding.EncodeToString(sum[:]),
		PEPClients: map[string]*http.Client{fixtures.UnknownPEP: other}}
	return env, pub
}

// TestConformance runs the testkit F1 and decision token cases against the PDP.
func TestConformance(t *testing.T) {
	env, _ := startPDP(t)
	for _, r := range kit.Run(env, cases.All(), kit.Filter{Targets: []string{kit.TargetPDP}}) {
		switch r.Status {
		case kit.Pass:
		case kit.Skip:
			t.Logf("%s SKIP %s", r.ID, strings.Join(r.Messages, "; "))
		default:
			t.Errorf("%s %s %s: %s", r.ID, r.Status, r.Title, strings.Join(r.Messages, "; "))
		}
	}
}

// TestDecisionEvents checks the F3 decision event of a decision against the spec schemas.
func TestDecisionEvents(t *testing.T) {
	env, pub := startPDP(t)
	spec := env.Spec
	req, _ := json.Marshal(fixtures.Request("alice", "public", "read", true))
	hreq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, env.URL(kit.TargetPDP)+"/access/v1/evaluation", strings.NewReader(string(req)))
	hreq.Header.Set("X-Request-ID", "tk-event-1")
	res, err := env.HTTP.Do(hreq)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	pub.Close(ctx)
	evs := pub.Captured()
	if len(evs) != 1 {
		t.Fatalf("%d events, want 1", len(evs))
	}
	e := evs[0]
	if e["requestid"] != "tk-event-1" || e["pepid"] != fixtures.TrustedPEP || e["policyrev"] != fixtures.Revision {
		t.Errorf("correlation keys: %v %v %v", e["requestid"], e["pepid"], e["policyrev"])
	}
	if spec == nil {
		t.Skip("no spec checkout")
	}
	doc, _ := json.Marshal(e)
	if err := spec.Validate("events/rules.v1.schema.json", doc); err != nil {
		t.Errorf("envelope: %v", err)
	}
	data, _ := json.Marshal(e["data"])
	if err := spec.Validate("events/decision.v1.schema.json", data); err != nil {
		t.Errorf("data: %v", err)
	}
}

// TestDecisionEventsAggregate: the window's event of repeated permits also meets the spec
// (envelope rules: a decision event names a decision id; decision.v1 data).
func TestDecisionEventsAggregate(t *testing.T) {
	env, pub := startPDP(t)
	pub.Aggregate = time.Minute
	req, _ := json.Marshal(fixtures.Request("alice", "public", "read", true))
	for range 3 {
		hreq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, env.URL(kit.TargetPDP)+"/access/v1/evaluation", strings.NewReader(string(req)))
		res, err := env.HTTP.Do(hreq)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	pub.Close(ctx)
	evs := pub.Captured()
	if len(evs) != 2 {
		t.Fatalf("%d events, want the first and the window's", len(evs))
	}
	sum := evs[1]
	a, _ := sum["data"].(map[string]any)["aggregate"].(map[string]any)
	if a["count"] != 2 || sum["decisionid"] != evs[0]["decisionid"] {
		t.Fatalf("window event: %v", sum)
	}
	if env.Spec == nil {
		t.Skip("no spec checkout")
	}
	doc, _ := json.Marshal(sum)
	if err := env.Spec.Validate("events/rules.v1.schema.json", doc); err != nil {
		t.Errorf("envelope: %v", err)
	}
	data, _ := json.Marshal(sum["data"])
	if err := env.Spec.Validate("events/decision.v1.schema.json", data); err != nil {
		t.Errorf("data: %v", err)
	}
}

// TestPepIDMustMatchCertificate checks the mTLS identity rule (403).
func TestPepIDMustMatchCertificate(t *testing.T) {
	env, _ := startPDP(t)
	req := fixtures.Request("alice", "public", "read", true)
	req["context"].(map[string]any)["pep_id"] = "pep-someone-else"
	b, _ := json.Marshal(req)
	hreq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, env.URL(kit.TargetPDP)+"/access/v1/evaluation", strings.NewReader(string(b)))
	hreq.Header.Set("Content-Type", "application/json")
	res, err := env.HTTP.Do(hreq)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d, want 403", res.StatusCode)
	}
}

// RT-02: revoking a session's tokens records their jti with a new generation, and later tokens
// carry it, so a receiver that holds the new generation re-evaluates the old token.
func TestTokenRevocation(t *testing.T) {
	env, _ := startPDP(t)
	issue := func() string {
		req, _ := json.Marshal(fixtures.Request("carol", "secret", "read", true))
		hreq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, env.URL(kit.TargetPDP)+"/access/v1/evaluation", strings.NewReader(string(req)))
		res, err := env.HTTP.Do(hreq)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var d struct {
			Context struct {
				Token string `json:"decision_token"`
			} `json:"context"`
		}
		_ = json.NewDecoder(res.Body).Decode(&d)
		if d.Context.Token == "" {
			t.Fatal("no decision token")
		}
		return d.Context.Token
	}
	claims := func(tok string) map[string]any {
		p := strings.Split(tok, ".")[1]
		b, _ := base64.RawURLEncoding.DecodeString(p)
		var c map[string]any
		_ = json.Unmarshal(b, &c)
		return c
	}
	old := issue()
	// KR-24: the obligations travel with their params, signed (carol's S page: watermark).
	if obl, _ := claims(old)["ztop_obl"].([]any); len(obl) != 1 || obl[0].(map[string]any)["type"] != "watermark" {
		t.Errorf("ztop_obl %v", claims(old)["ztop_obl"])
	}
	if claims(old)["rev_gen"] != 0.0 {
		t.Fatalf("first token rev_gen %v", claims(old)["rev_gen"])
	}
	body := `{"session_id":"s-carol","reason":"test"}`
	hreq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, env.URL(kit.TargetPDP)+"/access/v1/token-revocations", strings.NewReader(body))
	res, err := env.HTTP.Do(hreq)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Revoked int   `json:"revoked"`
		RevGen  int64 `json:"rev_gen"`
	}
	_ = json.NewDecoder(res.Body).Decode(&out)
	_ = res.Body.Close()
	if res.StatusCode != 200 || out.Revoked != 1 || out.RevGen != 1 {
		t.Fatalf("revocation: %d %+v, want 200 revoked 1 rev_gen 1", res.StatusCode, out)
	}
	if env.Spec != nil {
		b, _ := json.Marshal(out)
		if err := env.Spec.Validate("api/runtime/schemas/token_revocation_response.v1.schema.json", b); err != nil {
			t.Error(err)
		}
	}
	fresh := issue()
	if claims(fresh)["rev_gen"] != 1.0 {
		t.Errorf("token after the revocation has rev_gen %v, want 1", claims(fresh)["rev_gen"])
	}
	hreq, _ = http.NewRequestWithContext(context.Background(), http.MethodPost, env.URL(kit.TargetPDP)+"/access/v1/token-revocations", strings.NewReader(`{}`))
	res, err = env.HTTP.Do(hreq)
	if err == nil {
		_ = res.Body.Close()
		if res.StatusCode != 400 {
			t.Errorf("empty request: %d, want 400", res.StatusCode)
		}
	}
}

// RT-04: PEP attribute contracts come from the management API (M2 list, every page); a failed
// read keeps the last list.
func TestPepFetcher(t *testing.T) {
	var fail bool
	mgmt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail || r.URL.Path != "/mgmt/v1/peps" || r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		page := map[string]any{"items": []any{map[string]any{"metadata": map[string]any{"name": "pep-a"},
			"spec": map[string]any{"attribute_contract": []any{map[string]any{"name": "subject.properties.acr"}}}}},
			"next_page_token": "p2"}
		if r.URL.Query().Get("page_token") == "p2" {
			page = map[string]any{"items": []any{map[string]any{"metadata": map[string]any{"name": "pep-b"}, "spec": map[string]any{}}}}
		}
		_ = json.NewEncoder(w).Encode(page)
	}))
	defer mgmt.Close()
	reg := server.NewPepRegistry()
	f := &server.PepFetcher{Base: mgmt.URL, Token: func(context.Context) (string, error) { return "tok", nil }}
	if err := f.Once(context.Background(), reg); err != nil {
		t.Fatal(err)
	}
	if c := reg.Contract("pep-a"); len(c) != 1 || c[0] != "subject.properties.acr" || reg.Len() != 2 {
		t.Errorf("contracts %v, peps %d", c, reg.Len())
	}
	fail = true
	if err := f.Once(context.Background(), reg); err == nil || len(reg.Contract("pep-a")) != 1 {
		t.Errorf("failed read must keep the last list: %v", err)
	}
}

// RT-25: a subject token of a trusted issuer gives verified properties (issuer, acr, mapped
// claims) that count even for an S resource from a PEP whose contract does not cover them; a
// forged or foreign token is denied with DENY_TOKEN_INVALID and never reaches the policies.
func TestSubjectToken(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	b, _ := k.PublicKey.Bytes()
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256",
			"x": base64.RawURLEncoding.EncodeToString(b[1:33]), "y": base64.RawURLEncoding.EncodeToString(b[33:65])}}})
	}))
	defer jwks.Close()
	sign := func(key *ecdsa.PrivateKey, claims map[string]any) string {
		h, _ := json.Marshal(map[string]any{"alg": "ES256", "kid": "k1", "typ": "JWT"})
		p, _ := json.Marshal(claims)
		in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
		d := sha256.Sum256([]byte(in))
		r, s, _ := ecdsa.Sign(rand.Reader, key, d[:])
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return in + "." + base64.RawURLEncoding.EncodeToString(sig)
	}
	v, err := idtoken.New([]idtoken.Issuer{{Name: "partner", Issuer: "https://idp.partner.example.test", JWKSURI: jwks.URL,
		Audiences: []string{"ztop"}, Mappings: []idtoken.Mapping{{From: "org.clearance", To: "clearance"}}}}, jwks.Client())
	if err != nil {
		t.Fatal(err)
	}
	// "partner" as the tenant realm here: its acr is read as before (built-in mapping)
	srv := server.New(server.Config{Tenant: fixtures.Tenant, PublicBase: "https://default.test", Insecure: true,
		PIP: newSeedPIP(), IDTokens: v, Peps: server.NewPepRegistry(), RealmIdP: "partner"})
	content, _ := json.Marshal(fixtures.BundleContent())
	bundle, _ := policy.Load(context.Background(), fixtures.Revision, content)
	srv.SetBundle(bundle)
	ts := httptest.NewServer(srv)
	defer ts.Close()
	now := time.Now().Unix()
	claims := map[string]any{"iss": "https://idp.partner.example.test", "sub": "u-carol", "aud": "ztop", "exp": now + 300, "iat": now,
		"acr": "loa3", "amr": []any{"pwd", "hwk"}, "org": map[string]any{"clearance": "C"}}
	ask := func(tok string) (bool, []string) {
		req := fixtures.Request("carol", "secret", "read", false) // PEP without a contract: its own acr/clearance do not count
		p := req["subject"].(map[string]any)["properties"].(map[string]any)
		delete(p, "acr")
		p["id_token"] = tok
		body, _ := json.Marshal(req)
		hr, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/access/v1/evaluation", strings.NewReader(string(body)))
		res, err := ts.Client().Do(hr)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var d struct {
			Decision bool `json:"decision"`
			Context  struct {
				Reasons []string `json:"reason_codes"`
			} `json:"context"`
		}
		_ = json.NewDecoder(res.Body).Decode(&d)
		return d.Decision, d.Context.Reasons
	}
	if ok, r := ask(sign(k, claims)); !ok {
		t.Errorf("verified token (loa3 from the token): %v", r)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if ok, r := ask(sign(other, claims)); ok || r[0] != policy.DenyTokenInvalid {
		t.Errorf("forged token: %v %v", ok, r)
	}
	claims["aud"] = "someone-else"
	if ok, r := ask(sign(k, claims)); ok || r[0] != policy.DenyTokenInvalid {
		t.Errorf("wrong audience: %v %v", ok, r)
	}
	// "partner" as an external issuer (no RealmIdP). Without a LoaMapping naming it,
	// even its acr "loa3" is dropped (the realm's rules never read an external issuer's acr)
	srv = server.New(server.Config{Tenant: fixtures.Tenant, PublicBase: "https://default.test", Insecure: true,
		PIP: newSeedPIP(), IDTokens: v, Peps: server.NewPepRegistry()})
	srv.SetBundle(bundle)
	ts = httptest.NewServer(srv)
	defer ts.Close()
	claims["aud"] = "ztop"
	if ok, r := ask(sign(k, claims)); ok {
		t.Errorf("external issuer without a LoaMapping: acr loa3 taken: %v", r)
	}
	// the LoaMapping naming the issuer entry that verified the token ("partner") normalizes its
	// acr; the built-in one would not reach loa3 with these values
	c := fixtures.BundleContent()
	c["loa_mappings"] = map[string]any{
		"builtin": map[string]any{"rules": []any{map[string]any{"amr_any": []any{"pwd"}, "loa": "loa1"}}},
		"partner": map[string]any{"idp": "partner", "rules": []any{map[string]any{"acr": "2", "amr_all": []any{"pwd", "otp"}, "loa": "loa3"}}},
	}
	content, _ = json.Marshal(c)
	bundle, err = policy.Load(context.Background(), fixtures.Revision, content)
	if err != nil {
		t.Fatal(err)
	}
	srv.SetBundle(bundle)
	claims["aud"], claims["acr"], claims["amr"] = "ztop", "2", []any{"pwd", "otp"}
	if ok, r := ask(sign(k, claims)); !ok {
		t.Errorf("partner acr 2 + otp by the partner LoaMapping = loa3: %v", r)
	}
	c["loa_mappings"].(map[string]any)["partner"].(map[string]any)["idp"] = "another-idp"
	content, _ = json.Marshal(c)
	bundle, _ = policy.Load(context.Background(), fixtures.Revision, content)
	srv.SetBundle(bundle)
	if ok, _ := ask(sign(k, claims)); ok {
		t.Error("another IdP's LoaMapping applied to the partner token")
	}
}

// RT-28: with the metrics profile on, decisions are counted by outcome and reason.
func TestMetrics(t *testing.T) {
	srv := server.New(server.Config{Tenant: fixtures.Tenant, PublicBase: "https://default.test", Insecure: true,
		PIP: newSeedPIP(), Metrics: metrics.New(), Events: &server.Publisher{Publisher: cloudevents.New("", fixtures.Tenant, "pdp", "pdp-test", nil, nil)}})
	content, _ := json.Marshal(fixtures.BundleContent())
	b, _ := policy.Load(context.Background(), fixtures.Revision, content)
	srv.SetBundle(b)
	ts := httptest.NewServer(srv)
	defer ts.Close()
	body, _ := json.Marshal(fixtures.Request("alice", "public", "read", true))
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/access/v1/evaluation", strings.NewReader(string(body)))
	if res, err := ts.Client().Do(req); err == nil {
		_ = res.Body.Close()
	}
	mreq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/metrics", nil)
	res, err := ts.Client().Do(mreq)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out strings.Builder
	_, _ = io.Copy(&out, res.Body)
	if !strings.Contains(out.String(), `ztop_pdp_decisions_total{outcome="allow",reason="ALLOW_POLICY"} 1`) ||
		!strings.Contains(out.String(), "ztop_pdp_decision_seconds_count 1") ||
		// PF-3: decision events dropped, refused and waiting are seen
		!strings.Contains(out.String(), "ztop_pdp_decision_events_dropped 0") ||
		!strings.Contains(out.String(), "ztop_pdp_decision_events_refused 0") ||
		!strings.Contains(out.String(), "ztop_pdp_decision_events_queued ") {
		t.Errorf("metrics:\n%s", out.String())
	}
}

// D127 (RT-05/06): a tenant bundle with a policy model answers with the four-state result, and
// a permit whose obligation the calling PEP cannot carry out is a deny.
func TestPolicyModelBundle(t *testing.T) {
	model := map[string]any{
		"framework": "custom", "model_version": 1,
		"levels":          []any{map[string]any{"name": "hi", "n2sf_grades": []any{"C", "S"}}, map[string]any{"name": "lo", "n2sf_grades": []any{"O"}}},
		"subject_classes": []any{map[string]any{"name": "user", "kind": "human"}},
		"matrix": map[string]any{"user": map[string]any{
			"lo": map[string]any{"min_loa": "loa1"},
			"hi": map[string]any{"min_loa": "loa2", "obligations": []any{map[string]any{"type": "watermark"}}},
		}},
		"allow": map[string]any{"policy_set": "base"},
	}
	content, _ := json.Marshal(map[string]any{
		"policy_sets": map[string]any{"base": map[string]any{"policies": []any{"p"}, "combining": "deny-overrides"}},
		"policies": map[string]any{"p": map[string]any{"spec": map[string]any{"engine": "opa", "language": "rego",
			"source": map[string]any{"inline": "package p\nimport rego.v1\ndecision := {\"allow\": true, \"ttl\": 60}\n"}}}},
		"models": map[string]any{"m": model},
		"sites":  map[string]any{"all": map[string]any{"default": true, "resources": map[string]any{}, "model_ref": map[string]any{"name": "m"}}},
	})
	b, err := policy.Load(context.Background(), "default:tenant@1", content)
	if err != nil {
		t.Fatal(err)
	}
	peps := server.NewPepRegistry()
	if err := peps.Set([]byte(`[{"name":"pep-a","capabilities":["watermark"],"attribute_contract":[{"name":"subject.properties.acr"}]},
		{"name":"pep-b","capabilities":["record"],"attribute_contract":[{"name":"subject.properties.acr"}]}]`)); err != nil {
		t.Fatal(err)
	}
	srv := server.New(server.Config{Tenant: fixtures.Tenant, PublicBase: "https://default.test", Insecure: true, PIP: newSeedPIP(), Peps: peps})
	srv.SetBundle(b)
	ts := httptest.NewServer(srv)
	defer ts.Close()
	ask := func(pep, grade, acr string) map[string]any {
		body, _ := json.Marshal(map[string]any{
			"subject":  map[string]any{"type": "user", "id": "u-1", "properties": map[string]any{"acr": acr}},
			"resource": map[string]any{"type": "web_page", "id": "/x", "properties": map[string]any{"n2sf_grade": grade}},
			"action":   map[string]any{"name": "read"}, "context": map[string]any{"pep_id": pep}})
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/access/v1/evaluation", strings.NewReader(string(body)))
		res, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var d map[string]any
		_ = json.NewDecoder(res.Body).Decode(&d)
		c, _ := d["context"].(map[string]any)
		return c
	}
	if c := ask("pep-a", "O", "loa1"); c["result"] != "permit" || c["ttl"] != float64(60) {
		t.Errorf("lo: %v", c)
	}
	if c := ask("pep-a", "S", "loa1"); c["result"] != "pending" {
		t.Errorf("hi loa1: %v", c)
	}
	if c := ask("pep-a", "S", "loa2"); c["result"] != "permit_conditional" {
		t.Errorf("hi loa2 pep-a: %v", c)
	}
	if c := ask("pep-b", "S", "loa2"); c["result"] != "deny" || c["reason_codes"].([]any)[0] != policy.DenyObligationUnsupported {
		t.Errorf("hi loa2 pep-b: %v", c)
	}
}

// An approved revoke_session also revokes the session's decision tokens at the PDP (token_revocations,
// the PEP revocation feed), also when no PEP can carry the F5 command.
func TestRevokeSessionActionRevokesTokens(t *testing.T) {
	env, _ := startPDP(t)
	issue := func() map[string]any {
		req, _ := json.Marshal(fixtures.Request("carol", "secret", "read", true))
		hreq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, env.URL(kit.TargetPDP)+"/access/v1/evaluation", strings.NewReader(string(req)))
		res, err := env.HTTP.Do(hreq)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var d struct {
			Context struct {
				Token string `json:"decision_token"`
			} `json:"context"`
		}
		_ = json.NewDecoder(res.Body).Decode(&d)
		if d.Context.Token == "" {
			t.Fatal("no decision token")
		}
		b, _ := base64.RawURLEncoding.DecodeString(strings.Split(d.Context.Token, ".")[1])
		var c map[string]any
		_ = json.Unmarshal(b, &c)
		return c
	}
	if issue()["rev_gen"] != 0.0 {
		t.Fatal("first token rev_gen not 0")
	}
	now := time.Now().UTC()
	r := actionReq("revoke_session", "session", "once", now, func(r *modelv1.ActionRequest) {
		r.TenantID, r.Target.ID, r.RequestID = fixtures.Tenant, "s-carol", "req-term-1"
	})
	body, _ := json.Marshal(r)
	hreq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, env.URL(kit.TargetPDP)+"/context/v1/action-decisions", strings.NewReader(string(body)))
	res, err := env.HTTP.Do(hreq)
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Result string `json:"result"`
	}
	_ = json.NewDecoder(res.Body).Decode(&d)
	_ = res.Body.Close()
	if d.Result != "approve" {
		t.Fatalf("revoke_session decision %q, want approve", d.Result)
	}
	for i := 0; i < 50; i++ {
		if issue()["rev_gen"] == 1.0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("approved revoke_session did not revoke the session's decision tokens (rev_gen still 0)")
}

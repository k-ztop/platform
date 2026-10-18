package cases

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/k-ztop/platform/testkit/fixtures"
	"github.com/k-ztop/platform/testkit/kit"
)

const testIssuer = "https://transmitter.testkit.example"

type ssfEnv struct {
	aud    string
	signer *kit.Signer
}

// ssfSetup reads the receiver configuration and registers a fresh test transmitter.
func ssfSetup(t *kit.T, register bool) ssfEnv {
	r := t.Get(kit.TargetPIP, "/.well-known/ssf-configuration")
	t.ExpectStatus(r, 200)
	var cfg struct {
		Issuer string `json:"issuer"`
	}
	r.JSON(t, &cfg)
	e := ssfEnv{aud: cfg.Issuer, signer: kit.NewSigner("tk-" + kit.NewRequestID())}
	if register {
		hook := t.Env().Hooks.RegisterTransmitter
		if hook == nil {
			t.Skipf("no RegisterTransmitter hook: register %s as a Source (slot signal.ssf) to run this case", testIssuer)
		}
		b, _ := json.Marshal(e.signer.JWKS())
		if err := hook(testIssuer, b, e.aud); err != nil {
			t.Fatalf("register transmitter: %v", err)
		}
	}
	return e
}

// set builds CAEP session-revoked SET claims (RFC 8417, CAEP 1.0 3.1).
func (e ssfEnv) set(edit func(map[string]any)) map[string]any {
	c := map[string]any{
		"iss": testIssuer, "aud": e.aud, "iat": time.Now().Unix(), "jti": kit.NewRequestID(),
		"sub_id": map[string]any{"format": "iss_sub", "iss": fixtures.Issuer, "sub": fixtures.Subjects["mallory"].ID},
		"events": map[string]any{
			"https://schemas.openid.net/secevent/caep/event-type/session-revoked": map[string]any{
				"event_timestamp": time.Now().Unix(), "initiating_entity": "policy", "reason_admin": map[string]any{"en": "testkit"}},
		},
	}
	if edit != nil {
		edit(c)
	}
	return c
}

func push(t *kit.T, jws string) *kit.Resp {
	return t.Do(kit.TargetPIP, kit.Req{Method: http.MethodPost, Path: "/ssf/v1/push", Body: jws,
		ContentType: "application/secevent+jwt", Raw: true})
}

// expectRejected checks an RFC 8935 2.3 error. Any listed err code is accepted.
func expectRejected(t *kit.T, r *kit.Resp, codes ...string) {
	if r.Status == http.StatusNotFound {
		t.NotImplf("push endpoint missing")
	}
	if r.Status == http.StatusAccepted || r.Status/100 == 2 {
		t.Fatalf("SET accepted (%d), want rejection", r.Status)
	}
	if r.Status != 400 {
		t.Check(r.Status == 401 || r.Status == 403, "status %d, want 400/401/403", r.Status)
		return
	}
	t.ValidateJSON("api/runtime/schemas/ssf_push_error.v1.schema.json", r.Body)
	var e struct {
		Err string `json:"err"`
	}
	_ = json.Unmarshal(r.Body, &e)
	t.Check(has(codes, e.Err), "err %q, want one of %v", e.Err, codes)
}

func ssfCases() []kit.Case {
	pip := kit.TargetPIP
	return []kit.Case{
		{ID: "T-SSF-01", Title: "SSF 설정 메타데이터 (/.well-known/ssf-configuration)", Target: pip,
			Refs: []string{"UT-01", "ZT-PIP-08", "D66", "D116", "SSF 1.0 7"}, Run: func(t *kit.T) {
				r := t.Get(pip, "/.well-known/ssf-configuration")
				t.ExpectStatus(r, 200)
				t.ValidateJSON("api/runtime/schemas/ssf_configuration.v1.schema.json", r.Body)
				m := r.Map(t)
				t.Check(m["spec_version"] == "1_0", "spec_version %v", m["spec_version"])
				dm, _ := m["delivery_methods_supported"].([]any)
				ok := false
				for _, v := range dm {
					ok = ok || v == "urn:ietf:rfc:8935"
				}
				t.Check(ok, "push delivery (urn:ietf:rfc:8935) not supported: %v", dm)
			}},
		{ID: "T-SSF-02", Title: "미등록 송신자 SET 거부 (invalid_issuer)", Target: pip,
			Refs: []string{"UT-01", "IT-05", "기초설계 3.1 F4 SET 검증"}, Run: func(t *kit.T) {
				e := ssfSetup(t, false)
				c := e.set(func(c map[string]any) { c["iss"] = "https://unregistered.testkit.example" })
				expectRejected(t, push(t, e.signer.Sign(c, map[string]any{"typ": "secevent+jwt"})), "invalid_issuer", "authentication_failed", "access_denied")
			}},
		{ID: "T-SSF-03", Title: "등록 송신자의 정상 SET 수신 (202)", Target: pip,
			Refs: []string{"UT-01", "ZT-PIP-08", "D63", "RFC 8935 2.2"}, Run: func(t *kit.T) {
				e := ssfSetup(t, true)
				r := push(t, e.signer.Sign(e.set(nil), map[string]any{"typ": "secevent+jwt"}))
				t.Check(r.Status == http.StatusAccepted, "status %d, want 202: %s", r.Status, string(r.Body))
			}},
		{ID: "T-SSF-04", Title: "서명 위조 SET 거부 (등록 안 된 키)", Target: pip,
			Refs: []string{"UT-01", "UT-05", "기초설계 3.1 F4 SET 검증"}, Run: func(t *kit.T) {
				e := ssfSetup(t, true)
				other := kit.NewSigner(e.signer.Kid) // same kid, different key
				expectRejected(t, push(t, other.Sign(e.set(nil), map[string]any{"typ": "secevent+jwt"})), "invalid_key", "invalid_request")
			}},
		{ID: "T-SSF-05", Title: "같은 jti 재전송 거부", Target: pip,
			Refs: []string{"UT-01", "기초설계 3.1 F4 SET 검증"}, Run: func(t *kit.T) {
				e := ssfSetup(t, true)
				jws := e.signer.Sign(e.set(nil), map[string]any{"typ": "secevent+jwt"})
				first := push(t, jws)
				t.Check(first.Status == http.StatusAccepted, "first push %d", first.Status)
				expectRejected(t, push(t, jws), "invalid_request")
			}},
		{ID: "T-SSF-06", Title: "오래된 iat SET 거부", Target: pip,
			Refs: []string{"UT-01", "기초설계 3.1 F4 SET 검증"}, Run: func(t *kit.T) {
				e := ssfSetup(t, true)
				c := e.set(func(c map[string]any) { c["iat"] = time.Now().Add(-24 * time.Hour).Unix() })
				expectRejected(t, push(t, e.signer.Sign(c, map[string]any{"typ": "secevent+jwt"})), "invalid_request")
			}},
		{ID: "T-SSF-07", Title: "aud 불일치 SET 거부 (invalid_audience)", Target: pip,
			Refs: []string{"UT-01", "기초설계 3.1 F4 SET 검증"}, Run: func(t *kit.T) {
				e := ssfSetup(t, true)
				c := e.set(func(c map[string]any) { c["aud"] = strings.Replace(e.aud, "://", "://other-", 1) })
				expectRejected(t, push(t, e.signer.Sign(c, map[string]any{"typ": "secevent+jwt"})), "invalid_audience")
			}},
	}
}

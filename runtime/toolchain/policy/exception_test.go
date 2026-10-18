package policy_test

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/k-ztop/platform/runtime/toolchain/policy"
	"github.com/k-ztop/platform/testkit/fixtures"
)

func withExceptions(t *testing.T, ex map[string]any) (*policy.Bundle, error) {
	t.Helper()
	c := fixtures.BundleContent()
	c["trust_exceptions"] = ex
	raw, _ := json.Marshal(c)
	return policy.Load(context.Background(), fixtures.Revision, raw)
}

func exc(subject, resType, resID string, steps ...string) map[string]any {
	s := []any{}
	for _, x := range steps {
		s = append(s, x)
	}
	return map[string]any{
		"subject":     map[string]any{"type": "user", "id": subject},
		"resources":   []any{map[string]any{"type": resType, "id": resID}},
		"reason":      "test",
		"valid_from":  "2026-10-18T00:00:00Z",
		"valid_until": "2026-10-19T00:00:00Z",
		"conditions":  map[string]any{"skip_steps": s},
	}
}

// KF-PDP-10: a Published exception waives the risk stage for its subject and resources only,
// inside its validity, and never the grade.
func TestTrustException(t *testing.T) {
	b, err := withExceptions(t, map[string]any{
		"te-dave":    exc("u-dave", "web_page", "/demo/secret", policy.StepRiskThreshold),
		"te-mallory": exc("u-mallory", "web_page", "/demo/public", policy.StepRiskThreshold),
		"te-salary":  exc("u-mallory", "file", "/hr/salary", policy.StepRiskThreshold),
	})
	if err != nil {
		t.Fatal(err)
	}
	in := time.Date(2026, 10, 18, 9, 0, 0, 0, time.UTC)
	decide := func(subject, resource string, now time.Time) policy.Result {
		risk := map[string]any{}
		if s := fixtures.Subjects[subject]; s.Risk >= 0 {
			risk["risk.score"] = map[string]any{"score": float64(s.Risk)}
		}
		r, err := b.Decide(context.Background(), policy.Input{Request: fixtures.Request(subject, resource, "read", true),
			Attributes: risk, Now: now,
			Contract: []string{"subject.properties.acr", "subject.properties.clearance", "subject.properties.groups"}})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := decide("dave", "secret", in); !r.Allow || !slices.Contains(r.ReasonCodes, policy.TrustExceptionApplied) ||
		!slices.Equal(r.Exceptions, []string{"te-dave"}) {
		t.Errorf("dave/secret inside validity: %v %v %v", r.Allow, r.ReasonCodes, r.Exceptions)
	}
	if r := decide("dave", "secret", in.Add(24*time.Hour)); r.Allow || r.ReasonCodes[0] != policy.DenyRisk {
		t.Errorf("dave/secret at valid_until: %v %v, want DENY_RISK", r.Allow, r.ReasonCodes)
	}
	if r := decide("dave", "secret", in.Add(-10*time.Hour)); r.Allow {
		t.Errorf("dave/secret before valid_from: %v", r.ReasonCodes)
	}
	if r := decide("mallory", "public", in); !r.Allow {
		t.Errorf("mallory risk 90 with exception: %v", r.ReasonCodes)
	}
	if r := decide("mallory", "secret", in); r.Allow {
		t.Errorf("exception must not cover another resource: %v", r.ReasonCodes)
	}
	if r := decide("bob", "public", in); slices.Contains(r.ReasonCodes, policy.TrustExceptionApplied) {
		t.Errorf("exception must not cover another subject: %v", r.ReasonCodes)
	}
	if r := decide("mallory", "salary", in); r.Allow || r.ReasonCodes[0] != policy.DenyGrade {
		t.Errorf("grade is never skipped: %v %v", r.Allow, r.ReasonCodes)
	}
}

func TestTrustExceptionRejected(t *testing.T) {
	bad := map[string]map[string]any{
		"grade step": exc("u-dave", "web_page", "/demo/secret", "n2sf_grade"),
		"no steps":   exc("u-dave", "web_page", "/demo/secret"),
		"wildcard":   exc("u-dave", "web_page", "/demo/*", policy.StepRiskThreshold),
		"no subject": exc("", "web_page", "/demo/secret", policy.StepRiskThreshold),
	}
	rev := exc("u-dave", "web_page", "/demo/secret", policy.StepRiskThreshold)
	rev["valid_until"] = "2026-10-17T00:00:00Z"
	bad["until before from"] = rev
	for name, e := range bad {
		if _, err := withExceptions(t, map[string]any{"te": e}); err == nil {
			t.Errorf("%s: bundle should be rejected", name)
		}
	}
}

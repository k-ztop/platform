package policy_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/k-ztop/platform/runtime/toolchain/policy"
	"github.com/k-ztop/platform/testkit/fixtures"
)

func TestLoaMapping(t *testing.T) {
	c := fixtures.BundleContent()
	c["loa_mappings"] = map[string]any{"builtin": map[string]any{"rules": []any{
		map[string]any{"amr_any": []any{"hwk"}, "loa": "loa3"},
		map[string]any{"amr_all": []any{"pwd", "otp"}, "loa": "loa2"},
		map[string]any{"amr_any": []any{"pwd"}, "loa": "loa1"},
	}}}
	raw, _ := json.Marshal(c)
	b, err := policy.Load(context.Background(), fixtures.Revision, raw)
	if err != nil {
		t.Fatal(err)
	}
	decide := func(acr string, amr ...string) policy.Result {
		req := fixtures.Request("carol", "secret", "read", true) // S page with min_acr loa3
		p := req["subject"].(map[string]any)["properties"].(map[string]any)
		p["acr"] = acr
		a := []any{}
		for _, x := range amr {
			a = append(a, x)
		}
		p["amr"] = a
		r, err := b.Decide(context.Background(), policy.Input{Request: req, Contract: []string{
			"subject.properties.acr", "subject.properties.amr", "subject.properties.clearance", "subject.properties.groups"}})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := decide("2", "pwd", "hwk"); !r.Allow {
		t.Errorf("IdP acr 2 + hwk should map to loa3 and permit: %v", r.ReasonCodes)
	}
	if r := decide("2", "pwd", "otp"); r.Allow || r.ReasonCodes[0] != policy.StepUpRequired {
		t.Errorf("pwd+otp = loa2 should need step-up: %v %v", r.Allow, r.ReasonCodes)
	}
	if r := decide("weird"); r.Allow {
		t.Errorf("unmapped acr must not satisfy loa3: %v", r.ReasonCodes)
	}
	if r := decide("loa3"); !r.Allow {
		t.Errorf("K-ZTOP level kept as is: %v", r.ReasonCodes)
	}
}

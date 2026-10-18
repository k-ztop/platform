package cases

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/k-ztop/platform/testkit/fixtures"
	"github.com/k-ztop/platform/testkit/kit"
)

type attrResp struct {
	Values []struct {
		Entity map[string]string `json:"entity"`
		Name   string            `json:"name"`
		Value  json.RawMessage   `json:"value"`
		Stale  bool              `json:"stale"`
	} `json:"values"`
	Missing []struct {
		Entity map[string]string `json:"entity"`
		Name   string            `json:"name"`
		Reason string            `json:"reason"`
	} `json:"missing"`
}

func attributes(t *kit.T, body any) attrResp {
	r := t.Post(kit.TargetPIP, "/pip/v1/attributes", body)
	t.ExpectStatus(r, 200)
	t.ValidateJSON("api/runtime/schemas/attributes_response.v1.schema.json", r.Body)
	var out attrResp
	r.JSON(t, &out)
	return out
}

func pipCases() []kit.Case {
	pip := kit.TargetPIP
	return []kit.Case{
		{ID: "T-PIP-01", Title: "F2 속성 조회 응답 형식 (values·missing)", Target: pip,
			Refs: []string{"UT-01", "ZT-PIP-01", "TTA-2 5.4"}, Run: func(t *kit.T) {
				out := attributes(t, map[string]any{
					"entities": []any{map[string]any{"type": "user", "id": "u-testkit-nobody"}},
					"names":    []any{"risk.score", "hr.department"}, "max_age": 30})
				t.Check(len(out.Values)+len(out.Missing) == 2, "%d values + %d missing, want 2 in total", len(out.Values), len(out.Missing))
			}},
		{ID: "T-PIP-02", Title: "값을 줄 소스가 없으면 missing + NO_SOURCE", Target: pip,
			Refs: []string{"UT-01", "ZT-PIP-03", "TTA-2 5.4"}, Run: func(t *kit.T) {
				out := attributes(t, map[string]any{
					"entities": []any{map[string]any{"type": "device", "id": "d-testkit-unknown"}},
					"names":    []any{"device.posture"}})
				if t.Check(len(out.Missing) == 1, "missing %d, want 1", len(out.Missing)) {
					t.Check(out.Missing[0].Reason == "NO_SOURCE", "reason %q, want NO_SOURCE", out.Missing[0].Reason)
				}
			}},
		{ID: "T-PIP-03", Title: "위험점수 risk.score 값 형식 (0~100, 높을수록 위험)", Target: pip, Fixture: true,
			Refs: []string{"UT-01", "ZT-PIP-02", "D57", "D41"}, Run: func(t *kit.T) {
				s := fixtures.Subjects["mallory"]
				out := attributes(t, map[string]any{
					"entities": []any{map[string]any{"type": "user", "id": s.ID}}, "names": []any{"risk.score"}})
				if !t.Check(len(out.Values) == 1, "values %d, want 1", len(out.Values)) {
					return
				}
				t.ValidateJSON("data-model/risk.v1.schema.json", out.Values[0].Value)
				var r struct {
					Score int `json:"score"`
				}
				_ = json.Unmarshal(out.Values[0].Value, &r)
				t.Check(r.Score == s.Risk, "score %d, want %d", r.Score, s.Risk)
			}},
		{ID: "T-PIP-04", Title: "max_age보다 오래된 값은 stale:true로 돌려줌 (재수집 안 함)", Target: pip, Fixture: true,
			Refs: []string{"ZT-PIP-01", "기초설계 3.1 max_age"}, Run: func(t *kit.T) {
				time.Sleep(1100 * time.Millisecond)
				out := attributes(t, map[string]any{
					"entities": []any{map[string]any{"type": "user", "id": fixtures.Subjects["alice"].ID}},
					"names":    []any{"risk.score"}, "max_age": 1})
				if t.Check(len(out.Values) == 1, "values %d, want 1", len(out.Values)) {
					t.Check(out.Values[0].Stale, "value older than max_age without stale:true")
				}
			}},
		{ID: "T-PIP-05", Title: "잘못된 요청 → 400 Problem Details (invalid_request)", Target: pip,
			Refs: []string{"UT-09", "D35"}, Run: func(t *kit.T) {
				r := t.Do(pip, kit.Req{Method: http.MethodPost, Path: "/pip/v1/attributes", Body: map[string]any{"names": []any{"risk.score"}}, Raw: true})
				t.ExpectProblem(r, 400, "invalid_request")
			}},
		{ID: "T-PIP-06", Title: "속성 이름 형식 위반 → 400", Target: pip,
			Refs: []string{"UT-09", "기초설계 4.1"}, Run: func(t *kit.T) {
				r := t.Do(pip, kit.Req{Method: http.MethodPost, Path: "/pip/v1/attributes", Raw: true, Body: map[string]any{
					"entities": []any{map[string]any{"type": "user", "id": "u-1"}}, "names": []any{"Risk Score"}}})
				t.ExpectProblem(r, 400, "invalid_request")
			}},
	}
}

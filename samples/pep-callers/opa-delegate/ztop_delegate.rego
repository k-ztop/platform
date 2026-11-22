# SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
# Created: 2026-10-18
# Purpose: Rego policy that combines an organization rule with a K-ZTOP decision obtained from the PEP Agent.

# P4 OPA 위임 - 기관이 이미 쓰는 OPA 정책 안에서 K-ZTOP에 판단을 물어 함께 쓴다(OPA는 기관 것).
# 기관 규칙(여기서는 부서)과 K-ZTOP 판단(제로트러스트: 신원·기기·위험·등급)이 모두 허용해야 허용한다.
#
#   opa run --server --set=decision_logs.console=true ztop_delegate.rego   # 기관 OPA
#   input: {"user": {"id": "…", "id_token": "…", "device_id": "…", "department": "hr"}, "resource": {"id": "/demo/pages/S", "grade": "S"}, "action": "read"}
#
# K-ZTOP 주소는 data.ztop_config.pep_url(기본 같은 서버의 PEP Agent). 결정 캐시는 PEP Agent가 ttl 동안 하므로 여기서는 두지 않고,
# PEP Agent에 닿지 않으면 거부한다(raise_error false + 상태 확인).
package ztop.delegate

import rego.v1

default allow := false

default pep_url := "http://127.0.0.1:8280"

pep_url := data.ztop_config.pep_url

# 기관이 원래 갖고 있던 규칙 (예시)
org_allows if {
	input.action == "read"
	input.user.department in {"hr", "it"}
}

# 기기 id(input.user.device_id)가 있으면 함께 넘긴다: 실제 설치의 민감·기밀은 기기 상태를 본다(없으면 DENY_DEVICE)
subject_properties := object.union({"id_token": input.user.id_token}, {k: v | k := "device_id"; v := input.user.device_id})

ztop_request := {
	"subject": {"type": "user", "id": object.get(input.user, "id", ""), "properties": subject_properties},
	"resource": {"type": "web_page", "id": input.resource.id, "properties": {"n2sf_grade": input.resource.grade}},
	"action": {"name": input.action},
}

ztop := http.send({
	"method": "POST",
	"url": concat("", [pep_url, "/access/v1/evaluation"]),
	"headers": {"Content-Type": "application/json"},
	"body": ztop_request,
	"timeout": "1s",
	"raise_error": false,
	"cache": false,
})

ztop_ok if {
	ztop.status_code == 200
	ztop.body.decision == true
}

allow if {
	org_allows
	ztop_ok
}

# 앱에 돌려줄 설명: 누가 막았는지, 추가 인증이 필요한지, 지켜야 할 의무
step_up := [o.params | some o in object.get(ztop, ["body", "context", "obligations"], []); o.type == "step_up"]

obligations := [o | some o in object.get(ztop, ["body", "context", "obligations"], []); o.type != "step_up"]

reason := "org_policy" if not org_allows
else := "ztop_unreachable" if ztop.status_code != 200
else := concat(",", ztop.body.context.reason_codes) if not ztop_ok
else := "allow"

result := {"allow": allow, "reason": reason, "step_up": step_up, "obligations": obligations, "decision_id": object.get(ztop, ["body", "context", "decision_id"], "")}

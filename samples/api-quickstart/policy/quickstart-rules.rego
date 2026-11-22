# SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Purpose: Quickstart policy for the public demo API test. Approve is allowed to the
# approvers group; the interns group may not use resources under /quickstart/private/.

package quickstart.rules

import rego.v1

groups := object.get(input.subject, ["properties", "groups"], [])

private_resource if startswith(input.resource.id, "/quickstart/private/")

# 1) 결재(approve)는 approvers 그룹만 허용한다 (private 자원은 제외).
decision := {"allow": true, "reason_codes": ["ALLOW_POLICY"], "obligations": [], "ttl": 300} if {
	input.action.name == "approve"
	"approvers" in groups
	not private_resource
}

# 2) interns 그룹은 /quickstart/private/ 아래 자원을 쓰지 못한다 (기본 허용보다 우선).
decision := {"allow": false, "reason_codes": ["DENY_GROUP"], "obligations": [], "ttl": 0} if {
	private_resource
	"interns" in groups
}

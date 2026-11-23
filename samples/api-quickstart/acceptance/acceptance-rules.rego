# SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Acceptance policy for the K-ZTOP public demo (docs/acceptance-guide.md).
# Added to the policy set ztop-base next to ztop-base-actions (deny-overrides) while
# acceptance.py runs, and taken out again at the end.

package acceptance.rules

import rego.v1

groups := object.get(input.subject, ["properties", "groups"], [])

acr := object.get(input.subject, ["properties", "acr"], "")

private if startswith(input.resource.id, "/acceptance/private/")

docs if startswith(input.resource.id, "/acceptance/docs/")

# A1) approvers may approve documents, with a watermark (conditional permit, E-02)
decision := {
	"allow": true,
	"reason_codes": ["ALLOW_POLICY"],
	"obligations": [{"type": "watermark", "params": {"text": "ACCEPTANCE"}}],
	"ttl": 60,
} if {
	input.action.name == "approve"
	"approvers" in groups
	docs
}

# A2) interns may not touch private resources; wins over the default read permit (E-04)
decision := {"allow": false, "reason_codes": ["DENY_ACCEPTANCE_PRIVATE"], "obligations": [], "ttl": 0} if {
	private
	"interns" in groups
}

# A3) deleting a document needs loa2 or higher: step-up below it (E-06), permit at it (E-07)
decision := {
	"allow": false,
	"reason_codes": ["STEP_UP_REQUIRED"],
	"obligations": [{"type": "step_up", "params": {"acr_values": "loa2", "max_age": 300}}],
	"ttl": 0,
} if {
	input.action.name == "delete"
	docs
	not acr in {"loa2", "loa3"}
}

decision := {"allow": true, "reason_codes": ["ALLOW_POLICY"], "obligations": [], "ttl": 30} if {
	input.action.name == "delete"
	docs
	acr in {"loa2", "loa3"}
}

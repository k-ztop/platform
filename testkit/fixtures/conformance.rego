# K-ZTOP testkit conformance policy (Trust Algorithm stage ① rules only).
# Stages ② N2SF grade, ③ risk threshold and the attribute contract filter are fixed PDP code,
# so this policy deliberately does not look at clearance or risk.
#
# Decision contract (KR-1, draft): every Policy module defines `decision` as
#   {"allow": bool, "reason_codes": [..], "obligations": [{type, params}], "ttl": n}
# and leaves it undefined when the policy does not apply.
package ztop.conformance

import rego.v1

acr_rank := {"loa1": 1, "loa2": 2, "loa3": 3}

grade := object.get(input.resource, ["properties", "n2sf_grade"], "O")

subject_acr := object.get(input.subject, ["properties", "acr"], "")

groups := object.get(input.subject, ["properties", "groups"], [])

min_acr := object.get(input.resource, ["properties", "labels", "min_acr"], "")

step_up_needed if {
	min_acr != ""
	object.get(acr_rank, subject_acr, 0) < acr_rank[min_acr]
}

obligations := [{"type": "watermark"}] if grade == "S"

else := []

# Web pages: read with an optional minimum assurance level label.
decision := {
	"allow": false,
	"reason_codes": ["STEP_UP_REQUIRED"],
	"obligations": [{"type": "step_up", "params": {"acr_values": min_acr, "max_age": 300}}],
} if {
	input.resource.type == "web_page"
	input.action.name == "read"
	step_up_needed
}

decision := {"allow": true, "reason_codes": ["ALLOW_POLICY"], "obligations": obligations, "ttl": 300} if {
	input.resource.type == "web_page"
	input.action.name == "read"
	not step_up_needed
}

# Files: read and download. The grade stage decides who may see C and S files.
decision := {"allow": true, "reason_codes": ["ALLOW_POLICY"], "obligations": obligations, "ttl": 120} if {
	input.resource.type == "file"
	input.action.name in {"read", "download"}
}

# Servers: connect for the dev group only (others: no applicable policy).
decision := {"allow": true, "reason_codes": ["ALLOW_POLICY"], "obligations": [{"type": "record"}], "ttl": 60} if {
	input.resource.type == "server"
	input.action.name == "connect"
	"dev" in groups
}

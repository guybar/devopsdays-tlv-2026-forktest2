package lab.gate

import rego.v1

default allow := false

allow if count(deny) == 0

# Verified evidence of one kind (missing or unverified evidence never counts).
ev(kind) := [e |
	some e in input.evidence
	e.kind == kind
	e.verified == true
]

# Rule 1: verified build-identity evidence must exist (both stages)
deny contains "no verified build-identity evidence" if {
	count(ev("build-identity")) == 0
}

# Rule 2: its signature must have been verified (both stages)
deny contains "build-identity signature was not verified" if {
	some e in ev("build-identity")
	e.predicate.signatureVerified != true
}

# Rule 3: it must belong to the expected content (both stages)
deny contains "build-identity belongs to different content than expected_tree" if {
	some e in ev("build-identity")
	e.predicate.tree != input.expected_tree
}

# Rule 4: verified unit-test evidence must exist and have no failures (both stages)
deny contains "no verified unit-test evidence" if {
	count(ev("unit-test")) == 0
}

deny contains "unit tests failed" if {
	some e in ev("unit-test")
	e.predicate.failed > 0
}

# Rule 5 (STAGING only): verified security-scan evidence, no critical findings.
# High findings do not block.
deny contains "no verified security-scan evidence" if {
	input.stage == "STAGING"
	count(ev("security-scan")) == 0
}

deny contains "security scan found critical findings" if {
	input.stage == "STAGING"
	some e in ev("security-scan")
	e.predicate.critical > 0
}

# Rule 6 (PROD only): a verified release-approval by the required role must exist.
# The required role is fixed here, not read from the input.
required_role := "Release Manager"

approved_by_required_role if {
	some a in ev("release-approval")
	a.predicate.role == required_role
}

deny contains "no verified release-approval evidence" if {
	input.stage == "PROD"
	count(ev("release-approval")) == 0
}

deny contains "release-approval was not given by a Release Manager" if {
	input.stage == "PROD"
	count(ev("release-approval")) > 0
	not approved_by_required_role
}

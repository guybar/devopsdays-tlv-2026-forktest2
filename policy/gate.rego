package lab.gate

import rego.v1

default allow := false

allow if count(deny) == 0

# verified evidence of one kind (only verified == true counts)
ev(kind) := [e | some e in input.evidence; e.kind == kind; e.verified == true]

# 1. verified build-identity evidence must exist (both stages)
deny contains "no verified build-identity evidence" if count(ev("build-identity")) == 0

# 2. its signature must be verified (both stages)
deny contains "build-identity signature was not verified" if {
	some e in ev("build-identity")
	e.predicate.signatureVerified != true
}

# 3. it must belong to the expected content (both stages)
deny contains msg if {
	some e in ev("build-identity")
	e.predicate.tree != input.expected_tree
	msg := sprintf("build-identity is for tree %v, expected %v", [e.predicate.tree, input.expected_tree])
}

# 4. verified unit-test evidence with no failures (both stages)
deny contains "no verified unit-test evidence" if count(ev("unit-test")) == 0

deny contains msg if {
	some e in ev("unit-test")
	e.predicate.failed > 0
	msg := sprintf("unit tests failed: %v failing", [e.predicate.failed])
}

# 5. STAGING only: verified security-scan evidence, no critical findings
# (high findings do not block)
deny contains "no verified security-scan evidence" if {
	input.stage == "STAGING"
	count(ev("security-scan")) == 0
}

deny contains msg if {
	input.stage == "STAGING"
	some e in ev("security-scan")
	e.predicate.critical > 0
	msg := sprintf("security scan found %v critical findings", [e.predicate.critical])
}

# 6. PROD only: a verified release-approval by the required role
required_role := "Release Manager"

approved if {
	some a in ev("release-approval")
	a.predicate.role == required_role
}

deny contains "no verified release-approval evidence" if {
	input.stage == "PROD"
	count(ev("release-approval")) == 0
}

deny contains msg if {
	input.stage == "PROD"
	count(ev("release-approval")) > 0
	not approved
	msg := sprintf("release-approval has no approver with role %v", [required_role])
}

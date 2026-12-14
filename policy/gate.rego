package lab.gate

import rego.v1

default allow := false

allow if count(deny) == 0

ev(kind) := [e | some e in input.evidence; e.kind == kind; e.verified == true]

# build-identity must be present and verified
deny contains "no verified build-identity evidence" if {
	count(ev("build-identity")) == 0
}

# build-identity signature must be verified
deny contains "build-identity signature not verified" if {
	some e in ev("build-identity")
	e.predicate.signatureVerified != true
}

# build-identity tree must match the expected tree
deny contains "build-identity tree does not match expected tree" if {
	some e in ev("build-identity")
	e.predicate.tree != input.expected_tree
}

# unit-test evidence must be present and verified
deny contains "no verified unit-test evidence" if {
	count(ev("unit-test")) == 0
}

# unit tests must have zero failures
deny contains "unit tests have failures" if {
	some e in ev("unit-test")
	e.predicate.failed > 0
}

# STAGING: security-scan evidence must be present and verified
deny contains "no verified security-scan evidence" if {
	input.stage == "STAGING"
	count(ev("security-scan")) == 0
}

# STAGING: no critical vulnerabilities allowed
deny contains "security scan has critical vulnerabilities" if {
	input.stage == "STAGING"
	some e in ev("security-scan")
	e.predicate.critical > 0
}

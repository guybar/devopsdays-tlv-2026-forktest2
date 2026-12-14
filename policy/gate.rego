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

# STAGING and beyond: security scan must exist and be clean of critical findings
deny contains "no verified security-scan evidence" if {
	input.stage != "DEV"
	count(ev("security-scan")) == 0
}

deny contains "security scan has critical vulnerabilities" if {
	input.stage != "DEV"
	some e in ev("security-scan")
	e.predicate.critical > 0
}

# PROD: release-approval evidence from the Release Manager role is mandatory
required_role := "Release Manager"

deny contains "no verified release-approval evidence" if {
	input.stage == "PROD"
	count(ev("release-approval")) == 0
}

approved_by_role if {
	some a in ev("release-approval")
	a.predicate.role == required_role
}

deny contains reason if {
	input.stage == "PROD"
	count(ev("release-approval")) > 0
	not approved_by_role
	reason := sprintf("release approval is not from the %s role", [required_role])
}

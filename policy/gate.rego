package lab.gate

import rego.v1

default allow := false

allow if count(deny) == 0

# verified evidence of one kind (only verified == true counts)
ev(kind) := [e | some e in input.evidence; e.kind == kind; e.verified == true]

# 1 - no verified build identity (fail closed)
deny contains "no verified build-identity evidence" if count(ev("build-identity")) == 0

# 2 - commit signature not verified
deny contains "commit signature was not verified" if {
	some e in ev("build-identity")
	e.predicate.signatureVerified != true
}

# 3 - evidence belongs to different content
deny contains "build identity belongs to different content than expected_tree" if {
	some e in ev("build-identity")
	e.predicate.tree != input.expected_tree
}

# 4 - no verified unit-test evidence, or failed tests
deny contains "no verified unit-test evidence" if count(ev("unit-test")) == 0

deny contains "unit tests reported failures" if {
	some e in ev("unit-test")
	e.predicate.failed > 0
}

# 5 - STAGING only: security scan (high findings do not block)
deny contains "no verified security-scan evidence" if {
	input.stage == "STAGING"
	count(ev("security-scan")) == 0
}

deny contains "security scan reported critical findings" if {
	input.stage == "STAGING"
	some e in ev("security-scan")
	e.predicate.critical > 0
}

# 6 - PROD only: a verified release-approval from the required role must exist
required_role := "Release Manager"

approvals := ev("release-approval")

deny contains "no verified release-approval evidence" if {
	input.stage == "PROD"
	count(approvals) == 0
}

deny contains "no release-approval from the Release Manager role" if {
	input.stage == "PROD"
	count(approvals) > 0
	count([a | some a in approvals; a.predicate.role == required_role]) == 0
}

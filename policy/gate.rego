# Promotion policy. Evidence is collected by the platform; this file only DECIDES.
package lab.gate

import rego.v1

default allow := false

allow if count(deny) == 0

ev(kind) := [e | some e in input.evidence; e.kind == kind; e.verified == true]

# every stage: the content was built once, from a signed commit, and its unit tests passed
deny contains "no verified build-identity evidence" if count(ev("build-identity")) == 0

deny contains "commit signature was not verified" if {
	some e in ev("build-identity")
	not e.predicate.signatureVerified
}

deny contains "build identity belongs to different content" if {
	input.expected_tree != ""
	some e in ev("build-identity")
	e.predicate.tree != input.expected_tree
}

deny contains "no verified unit-test evidence" if count(ev("unit-test")) == 0

deny contains "unit tests failed" if {
	some e in ev("unit-test")
	e.predicate.failed > 0
}

# STAGING and beyond: security scan must exist and be clean of critical findings
deny contains "no verified security-scan evidence" if {
	input.stage != "DEV"
	count(ev("security-scan")) == 0
}

deny contains "critical vulnerabilities found" if {
	input.stage != "DEV"
	some e in ev("security-scan")
	e.predicate.critical > 0
}

# PROD (release): an approval from the Release Manager role is mandatory (role-based approval).
required_role := "Release Manager"

deny contains "no verified release-approval evidence" if {
	input.stage == "PROD"
	count(ev("release-approval")) == 0
}

approved_by_role if {
	some a in ev("release-approval")
	a.predicate.role == required_role
}

# an approval from another role does not count; one approval from the required role is enough
deny contains reason if {
	input.stage == "PROD"
	count(ev("release-approval")) > 0
	not approved_by_role
	reason := sprintf("release approval is not from the %s role", [required_role])
}

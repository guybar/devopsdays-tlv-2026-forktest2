package lab.gate

import rego.v1

# Shared base input: a fully valid DEV payload
good_dev := {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [
		{
			"kind": "build-identity",
			"verified": true,
			"predicate": {"signatureVerified": true, "tree": "abc123"},
		},
		{
			"kind": "unit-test",
			"verified": true,
			"predicate": {"failed": 0},
		},
	],
}

# Shared base input: a fully valid STAGING payload (adds security-scan)
good_staging := {
	"stage": "STAGING",
	"expected_tree": "abc123",
	"evidence": [
		{
			"kind": "build-identity",
			"verified": true,
			"predicate": {"signatureVerified": true, "tree": "abc123"},
		},
		{
			"kind": "unit-test",
			"verified": true,
			"predicate": {"failed": 0},
		},
		{
			"kind": "security-scan",
			"verified": true,
			"predicate": {"critical": 0, "high": 2},
		},
	],
}

# --- allow ---

test_allow_dev if {
	allow with input as good_dev
}

test_allow_staging if {
	allow with input as good_staging
}

# --- deny: no build-identity ---

test_deny_no_build_identity if {
	inp := json.patch(good_dev, [{"op": "remove", "path": "/evidence/0"}])
	deny["no verified build-identity evidence"] with input as inp
}

# --- deny: signature not verified ---

test_deny_signature_not_verified if {
	inp := json.patch(good_dev, [{"op": "replace", "path": "/evidence/0/predicate/signatureVerified", "value": false}])
	deny["build-identity signature not verified"] with input as inp
}

# --- deny: wrong content tree ---

test_deny_wrong_tree if {
	inp := json.patch(good_dev, [{"op": "replace", "path": "/evidence/0/predicate/tree", "value": "different"}])
	deny["build-identity belongs to different content"] with input as inp
}

# --- deny: no unit-test ---

test_deny_no_unit_test if {
	inp := json.patch(good_dev, [{"op": "remove", "path": "/evidence/1"}])
	deny["no verified unit-test evidence"] with input as inp
}

# --- deny: unit test failures ---

test_deny_unit_test_failures if {
	inp := json.patch(good_dev, [{"op": "replace", "path": "/evidence/1/predicate/failed", "value": 3}])
	deny["unit tests have failures"] with input as inp
}

# --- deny: no security-scan (STAGING only) ---

test_deny_no_security_scan_staging if {
	inp := json.patch(good_staging, [{"op": "remove", "path": "/evidence/2"}])
	deny["no verified security-scan evidence"] with input as inp
}

test_allow_no_security_scan_dev if {
	# DEV has no security-scan evidence but should still allow
	allow with input as good_dev
}

# --- deny: critical findings (STAGING only) ---

test_deny_critical_findings_staging if {
	inp := json.patch(good_staging, [{"op": "replace", "path": "/evidence/2/predicate/critical", "value": 1}])
	deny["security scan has critical findings"] with input as inp
}

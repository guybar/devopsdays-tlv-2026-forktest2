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

# Shared base input: a fully valid PROD payload (adds release-approval by a Release Manager)
good_prod := {
	"stage": "PROD",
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
			"predicate": {"critical": 0, "high": 0},
		},
		{
			"kind": "release-approval",
			"verified": true,
			"predicate": {"approver": "Rita Release-Manager", "role": "Release Manager", "ticket": "CHG0012345"},
		},
	],
}

# --- allow PROD ---

test_allow_prod if {
	allow with input as good_prod
}

# --- deny: no release-approval (PROD only) ---

test_deny_no_release_approval_prod if {
	inp := json.patch(good_prod, [{"op": "remove", "path": "/evidence/3"}])
	deny["no verified release-approval evidence"] with input as inp
}

# --- deny: wrong role (PROD only) ---

test_deny_wrong_role_prod if {
	inp := json.patch(good_prod, [{"op": "replace", "path": "/evidence/3/predicate/role", "value": "Developer"}])
	not allow with input as inp
}

# --- a wrong-role approval does not block a later correct one ---

test_allow_prod_with_both_roles if {
	inp := {
		"stage": "PROD",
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
				"predicate": {"critical": 0, "high": 0},
			},
			{
				"kind": "release-approval",
				"verified": true,
				"predicate": {"approver": "Dev Dan", "role": "Developer", "ticket": "CHG0000001"},
			},
			{
				"kind": "release-approval",
				"verified": true,
				"predicate": {"approver": "Rita Release-Manager", "role": "Release Manager", "ticket": "CHG0012345"},
			},
		],
	}
	allow with input as inp
}

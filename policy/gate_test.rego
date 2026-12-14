package lab.gate

import rego.v1

# --- helpers ---

good_identity := {
	"kind": "build-identity",
	"verified": true,
	"signer": "ci-key",
	"predicate": {"signatureVerified": true, "tree": "abc123"},
}

good_unit_test := {
	"kind": "unit-test",
	"verified": true,
	"signer": "ci-key",
	"predicate": {"failed": 0, "passed": 10},
}

good_security_scan := {
	"kind": "security-scan",
	"verified": true,
	"signer": "ci-key",
	"predicate": {"critical": 0, "high": 2},
}

base_dev := {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [good_identity, good_unit_test],
}

base_staging := {
	"stage": "STAGING",
	"expected_tree": "abc123",
	"evidence": [good_identity, good_unit_test, good_security_scan],
}

# --- DEV: allow ---

test_dev_allow if {
	allow with input as base_dev
}

# --- DEV: deny - missing build-identity ---

test_dev_deny_no_identity if {
	inp := object.union(base_dev, {"evidence": [good_unit_test]})
	deny["no verified build-identity evidence"] with input as inp
}

# --- DEV: deny - signature not verified ---

test_dev_deny_signature_not_verified if {
	bad := object.union(good_identity, {"predicate": {"signatureVerified": false, "tree": "abc123"}})
	inp := object.union(base_dev, {"evidence": [bad, good_unit_test]})
	deny["build-identity signature not verified"] with input as inp
}

# --- DEV: deny - tree mismatch ---

test_dev_deny_tree_mismatch if {
	bad := object.union(good_identity, {"predicate": {"signatureVerified": true, "tree": "wrong"}})
	inp := object.union(base_dev, {"evidence": [bad, good_unit_test]})
	deny["build-identity tree does not match expected tree"] with input as inp
}

# --- DEV: deny - missing unit-test ---

test_dev_deny_no_unit_test if {
	inp := object.union(base_dev, {"evidence": [good_identity]})
	deny["no verified unit-test evidence"] with input as inp
}

# --- DEV: deny - unit test failures ---

test_dev_deny_unit_test_failures if {
	bad := object.union(good_unit_test, {"predicate": {"failed": 2, "passed": 8}})
	inp := object.union(base_dev, {"evidence": [good_identity, bad]})
	deny["unit tests have failures"] with input as inp
}

# --- STAGING: allow ---

test_staging_allow if {
	allow with input as base_staging
}

# --- STAGING: deny - missing security-scan ---

test_staging_deny_no_scan if {
	inp := object.union(base_staging, {"evidence": [good_identity, good_unit_test]})
	deny["no verified security-scan evidence"] with input as inp
}

# --- STAGING: deny - critical vulnerabilities ---

test_staging_deny_critical if {
	bad := object.union(good_security_scan, {"predicate": {"critical": 1, "high": 0}})
	inp := object.union(base_staging, {"evidence": [good_identity, good_unit_test, bad]})
	deny["security scan has critical vulnerabilities"] with input as inp
}

# --- STAGING: high severities alone do not deny ---

test_staging_allow_with_high if {
	allow with input as base_staging
}

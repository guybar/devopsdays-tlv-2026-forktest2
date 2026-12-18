package lab.gate_test

import data.lab.gate
import rego.v1

bi := {"kind": "build-identity", "verified": true, "signer": "ci", "predicate": {"signatureVerified": true, "tree": "abc"}}

ut := {"kind": "unit-test", "verified": true, "signer": "ci", "predicate": {"failed": 0}}

sc := {"kind": "security-scan", "verified": true, "signer": "ci", "predicate": {"critical": 0, "high": 3}}

mk(stage, evs) := {"stage": stage, "expected_tree": "abc", "evidence": evs}

# all good
test_allow_dev if gate.allow with input as mk("DEV", [bi, ut])

test_allow_staging if gate.allow with input as mk("STAGING", [bi, ut, sc])

# rule 1
test_allow_r1_identity_present if not gate.deny["no verified build-identity evidence"] with input as mk("DEV", [bi, ut])

test_deny_r1_missing if gate.deny["no verified build-identity evidence"] with input as mk("DEV", [ut])

test_deny_r1_unverified_record if gate.deny["no verified build-identity evidence"] with input as mk("DEV", [object.union(bi, {"verified": false}), ut])

# rule 2
test_allow_r2_signature_ok if not gate.deny["build-identity signature was not verified"] with input as mk("DEV", [bi, ut])

test_deny_r2_bad_signature if gate.deny["build-identity signature was not verified"] with input as mk("DEV", [object.union(bi, {"predicate": {"signatureVerified": false, "tree": "abc"}}), ut])

# rule 3
test_allow_r3_same_tree if count({r | some r in gate.deny; startswith(r, "build-identity is for tree")}) == 0 with input as mk("DEV", [bi, ut])

test_deny_r3_other_tree if {
	r := gate.deny with input as mk("DEV", [object.union(bi, {"predicate": {"signatureVerified": true, "tree": "other"}}), ut])
	count({x | some x in r; startswith(x, "build-identity is for tree")}) == 1
}

# rule 4
test_allow_r4_tests_pass if not gate.deny["no verified unit-test evidence"] with input as mk("DEV", [bi, ut])

test_deny_r4_missing if gate.deny["no verified unit-test evidence"] with input as mk("DEV", [bi])

test_deny_r4_failed if {
	r := gate.deny with input as mk("DEV", [bi, object.union(ut, {"predicate": {"failed": 2}})])
	count({x | some x in r; startswith(x, "unit tests failed")}) == 1
}

test_allow_r4_failed_zero if count({x | some x in gate.deny; startswith(x, "unit tests failed")}) == 0 with input as mk("DEV", [bi, ut])

# rule 5 (STAGING only)
test_allow_r5_dev_needs_no_scan if gate.allow with input as mk("DEV", [bi, ut])

test_allow_r5_scan_present if not gate.deny["no verified security-scan evidence"] with input as mk("STAGING", [bi, ut, sc])

test_deny_r5_missing_scan_staging if gate.deny["no verified security-scan evidence"] with input as mk("STAGING", [bi, ut])

test_deny_r5_critical if {
	r := gate.deny with input as mk("STAGING", [bi, ut, object.union(sc, {"predicate": {"critical": 1, "high": 0}})])
	count({x | some x in r; startswith(x, "security scan found")}) == 1
}

test_allow_r5_high_does_not_block if gate.allow with input as mk("STAGING", [bi, ut, object.union(sc, {"predicate": {"critical": 0, "high": 9}})])

test_deny_missing_everything if not gate.allow with input as mk("DEV", [])

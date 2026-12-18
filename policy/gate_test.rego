package lab.gate_test

import rego.v1

import data.lab.gate

bi(sig, tree) := {"kind": "build-identity", "verified": true, "signer": "ci", "predicate": {"signatureVerified": sig, "tree": tree}}

ut(f) := {"kind": "unit-test", "verified": true, "signer": "ci", "predicate": {"failed": f}}

ss(c) := {"kind": "security-scan", "verified": true, "signer": "ci", "predicate": {"critical": c, "high": 0}}

good := [bi(true, "T1"), ut(0)]

mk(stage, ev) := {"stage": stage, "expected_tree": "T1", "evidence": ev}

# baseline
test_allow_dev if gate.allow with input as mk("DEV", good)

# rule 1
test_r1_deny_missing_identity if {
	"no verified build-identity evidence" in gate.deny with input as mk("DEV", [ut(0)])
}

test_r1_deny_unverified_identity if {
	"no verified build-identity evidence" in gate.deny with input as mk("DEV", [object.union(bi(true, "T1"), {"verified": false}), ut(0)])
}

test_r1_allow_present if not gate.deny["no verified build-identity evidence"] with input as mk("DEV", good)

# rule 2
test_r2_deny_unsigned if {
	"commit signature was not verified" in gate.deny with input as mk("DEV", [bi(false, "T1"), ut(0)])
}

test_r2_allow_signed if not gate.deny["commit signature was not verified"] with input as mk("DEV", good)

# rule 3
test_r3_deny_other_tree if {
	"build identity belongs to different content than expected_tree" in gate.deny with input as mk("DEV", [bi(true, "OTHER"), ut(0)])
}

test_r3_allow_same_tree if not gate.deny["build identity belongs to different content than expected_tree"] with input as mk("DEV", good)

# rule 4
test_r4_deny_missing_tests if {
	"no verified unit-test evidence" in gate.deny with input as mk("DEV", [bi(true, "T1")])
}

test_r4_deny_failed_tests if {
	"unit tests reported failures" in gate.deny with input as mk("DEV", [bi(true, "T1"), ut(2)])
}

test_r4_allow_passing_tests if gate.allow with input as mk("DEV", [bi(true, "T1"), ut(0)])

# rule 5
test_r5_deny_staging_missing_scan if {
	"no verified security-scan evidence" in gate.deny with input as mk("STAGING", good)
}

test_r5_deny_staging_critical if {
	"security scan reported critical findings" in gate.deny with input as mk("STAGING", array.concat(good, [ss(1)]))
}

test_r5_allow_staging_clean if gate.allow with input as mk("STAGING", array.concat(good, [ss(0)]))

test_r5_allow_dev_without_scan if gate.allow with input as mk("DEV", good)

test_fail_closed_empty_evidence if not gate.allow with input as mk("DEV", [])

# rule 6 (PROD approval by role)
ra(role) := {"kind": "release-approval", "verified": true, "signer": "cm", "predicate": {"approver": "x", "role": role, "ticket": "T-1"}}

test_r6_deny_prod_no_approval if {
	"no verified release-approval evidence" in gate.deny with input as mk("PROD", good)
}

test_r6_deny_prod_unverified_approval if {
	"no verified release-approval evidence" in gate.deny with input as mk("PROD", array.concat(good, [object.union(ra("Release Manager"), {"verified": false})]))
}

test_r6_deny_prod_wrong_role if {
	"no release-approval from the Release Manager role" in gate.deny with input as mk("PROD", array.concat(good, [ra("Developer")]))
}

test_r6_allow_prod_release_manager if gate.allow with input as mk("PROD", array.concat(good, [ra("Release Manager")]))

test_r6_wrong_role_does_not_block_correct if gate.allow with input as mk("PROD", array.concat(good, [ra("Developer"), ra("Release Manager")]))

test_r6_dev_needs_no_approval if gate.allow with input as mk("DEV", good)

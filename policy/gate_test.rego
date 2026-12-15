package lab.gate_test

import rego.v1

import data.lab.gate

bi := {"kind": "build-identity", "verified": true, "signer": "ci", "predicate": {"signatureVerified": true, "tree": "abc"}}

ut := {"kind": "unit-test", "verified": true, "signer": "ci", "predicate": {"failed": 0}}

sc := {"kind": "security-scan", "verified": true, "signer": "ci", "predicate": {"critical": 0, "high": 3}}

mk(stage, evs) := {"stage": stage, "expected_tree": "abc", "evidence": evs}

# Rule 1
test_r1_allow if gate.allow with input as mk("DEV", [bi, ut])

test_r1_deny_missing if {
	not gate.allow with input as mk("DEV", [ut])
	"no verified build-identity evidence" in gate.deny with input as mk("DEV", [ut])
}

test_r1_deny_unverified_record if {
	"no verified build-identity evidence" in gate.deny with input as mk("DEV", [object.union(bi, {"verified": false}), ut])
}

# Rule 2
test_r2_allow if gate.allow with input as mk("STAGING", [bi, ut, sc])

test_r2_deny if {
	e := object.union(bi, {"predicate": {"signatureVerified": false, "tree": "abc"}})
	not gate.allow with input as mk("DEV", [e, ut])
	"build-identity signature was not verified" in gate.deny with input as mk("DEV", [e, ut])
}

# Rule 3
test_r3_allow if gate.allow with input as mk("DEV", [bi, ut])

test_r3_deny if {
	e := object.union(bi, {"predicate": {"signatureVerified": true, "tree": "other"}})
	not gate.allow with input as mk("STAGING", [e, ut, sc])
	"build-identity belongs to different content than expected_tree" in gate.deny with input as mk("STAGING", [e, ut, sc])
}

# Rule 4
test_r4_allow if gate.allow with input as mk("DEV", [bi, ut])

test_r4_deny_missing if {
	not gate.allow with input as mk("DEV", [bi])
	"no verified unit-test evidence" in gate.deny with input as mk("DEV", [bi])
}

test_r4_deny_failed if {
	e := object.union(ut, {"predicate": {"failed": 2}})
	"unit tests failed" in gate.deny with input as mk("DEV", [bi, e])
}

# Rule 5 (STAGING only)
test_r5_allow_staging_high_does_not_block if gate.allow with input as mk("STAGING", [bi, ut, sc])

test_r5_allow_dev_without_scan if gate.allow with input as mk("DEV", [bi, ut])

test_r5_deny_missing_scan if {
	not gate.allow with input as mk("STAGING", [bi, ut])
	"no verified security-scan evidence" in gate.deny with input as mk("STAGING", [bi, ut])
}

test_r5_deny_critical if {
	e := object.union(sc, {"predicate": {"critical": 1, "high": 0}})
	"security scan found critical findings" in gate.deny with input as mk("STAGING", [bi, ut, e])
}

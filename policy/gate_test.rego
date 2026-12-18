package lab.gate_test

import rego.v1

import data.lab.gate

good := [
	{"kind": "build-identity", "verified": true, "predicate": {"signatureVerified": true, "tree": "t", "actor": "dev1"}},
	{"kind": "unit-test", "verified": true, "predicate": {"failed": 0}},
	{"kind": "security-scan", "verified": true, "predicate": {"critical": 0}},
]

test_dev_allowed if gate.allow with input as {"stage": "DEV", "expected_tree": "t", "evidence": good}
test_unsigned_denied if not gate.allow with input as {"stage": "DEV", "expected_tree": "", "evidence": [{"kind": "build-identity", "verified": true, "predicate": {"signatureVerified": false}}, {"kind": "unit-test", "verified": true, "predicate": {"failed": 0}}]}
test_prod_needs_approval if not gate.allow with input as {"stage": "PROD", "expected_tree": "t", "evidence": good}
test_prod_allowed if gate.allow with input as {"stage": "PROD", "expected_tree": "t", "evidence": array.concat(good, [{"kind": "release-approval", "verified": true, "predicate": {"approver": "Rita", "role": "Release Manager"}}])}
test_wrong_role_denied if not gate.allow with input as {"stage": "PROD", "expected_tree": "t", "evidence": array.concat(good, [{"kind": "release-approval", "verified": true, "predicate": {"approver": "Sam", "role": "Developer"}}])}
test_critical_blocks_staging if not gate.allow with input as {"stage": "STAGING", "expected_tree": "t", "evidence": [good[0], good[1], {"kind": "security-scan", "verified": true, "predicate": {"critical": 2}}]}
test_correct_role_wins_over_wrong_role if gate.allow with input as {"stage": "PROD", "expected_tree": "t", "evidence": array.concat(good, [{"kind": "release-approval", "verified": true, "predicate": {"approver": "Sam", "role": "Developer"}}, {"kind": "release-approval", "verified": true, "predicate": {"approver": "Rita", "role": "Release Manager"}}])}

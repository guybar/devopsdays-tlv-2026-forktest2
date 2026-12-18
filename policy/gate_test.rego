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
test_critical_blocks_staging if not gate.allow with input as {"stage": "STAGING", "expected_tree": "t", "evidence": [good[0], good[1], {"kind": "security-scan", "verified": true, "predicate": {"critical": 2}}]}

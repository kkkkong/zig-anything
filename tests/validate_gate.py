import json
import sys

import jsonschema

if len(sys.argv) != 3:
    print("usage: validate_gate.py <gate-schema> <gate.json>", file=sys.stderr)
    sys.exit(2)

schema_path, evidence_path = sys.argv[1], sys.argv[2]
with open(schema_path, encoding="utf-8") as handle:
    schema = json.load(handle)
with open(evidence_path, encoding="utf-8") as handle:
    evidence = json.load(handle)

jsonschema.validate(evidence, schema)
assert "timestamp" not in evidence, "gate evidence must not contain wall-clock timestamps"
assert "evidence" not in evidence, "gate evidence must not contain checkout-specific paths"
if evidence["passed"]:
    assert "error" not in evidence
else:
    assert evidence["error"]["code"]

print(f"gate evidence schema: OK (passed={evidence['passed']})")

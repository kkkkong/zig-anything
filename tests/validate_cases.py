import json
import re
import sys

import jsonschema

if len(sys.argv) != 4:
    print("usage: validate_cases.py <case-schema> <cases.jsonl> <expected-count>", file=sys.stderr)
    sys.exit(2)

schema_path, cases_path, expected_count = sys.argv[1], sys.argv[2], int(sys.argv[3])

with open(schema_path, encoding="utf-8") as handle:
    schema = json.load(handle)
validator = jsonschema.Draft202012Validator(schema)

ids = set()
count = 0
with open(cases_path, encoding="utf-8") as handle:
    for line_no, raw_line in enumerate(handle, 1):
        line = raw_line.strip()
        if not line:
            continue
        count += 1
        try:
            case = json.loads(line)
            validator.validate(case)
        except Exception as error:
            print(f"{cases_path}:{line_no}: {error}", file=sys.stderr)
            raise
        if case["v"] != 1:
            raise AssertionError(f"{cases_path}:{line_no}: v must be 1")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", case["id"]):
            raise AssertionError(f"{cases_path}:{line_no}: malformed id")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", case["meta"]["source_hash"]):
            raise AssertionError(f"{cases_path}:{line_no}: malformed meta.source_hash")
        if case["id"] in ids:
            raise AssertionError(f"{cases_path}:{line_no}: duplicate id {case['id']}")
        ids.add(case["id"])

if count != expected_count:
    raise AssertionError(f"{cases_path}: expected {expected_count} cases, found {count}")

print(f"case schema: OK ({count} cases, {len(ids)} unique ids)")

import json
import sys

import jsonschema

if len(sys.argv) not in (3, 4):
    print(
        "usage: validate_result.py <result-schema> <data.json> [label]",
        file=sys.stderr,
    )
    sys.exit(2)

schema_path, data_path = sys.argv[1], sys.argv[2]
label = sys.argv[3] if len(sys.argv) == 4 else data_path

with open(schema_path, encoding="utf-8") as handle:
    schema = json.load(handle)
with open(data_path, encoding="utf-8") as handle:
    data = json.load(handle)

validator = jsonschema.Draft202012Validator(schema)
errors = sorted(validator.iter_errors(data), key=lambda error: list(error.path))
if errors:
    for error in errors:
        print(f"{label}:{error.json_path}: {error.message}", file=sys.stderr)
    sys.exit(1)

print(f"{label} result schema: OK")

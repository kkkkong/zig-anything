import json
import sys

import jsonschema

if len(sys.argv) not in (3, 4):
    print(
        "usage: validate_profile.py <profile-result-schema> <profile-data.json> [label]",
        file=sys.stderr,
    )
    sys.exit(2)

schema_path, data_path = sys.argv[1], sys.argv[2]
label = sys.argv[3] if len(sys.argv) == 4 else data_path

with open(schema_path, encoding="utf-8") as handle:
    schema = json.load(handle)
with open(data_path, encoding="utf-8") as handle:
    data = json.load(handle)

try:
    jsonschema.Draft202012Validator.check_schema(schema)
except jsonschema.SchemaError as error:
    print(f"{schema_path}: invalid schema: {error.message}", file=sys.stderr)
    sys.exit(1)

validator = jsonschema.Draft202012Validator(schema)
errors = sorted(
    validator.iter_errors(data),
    key=lambda error: ([str(part) for part in error.path], error.message),
)
if errors:
    for error in errors:
        print(f"{label}:{error.json_path}: {error.message}", file=sys.stderr)
    sys.exit(1)

pick = data["pick"]["function"] if isinstance(data["pick"], dict) else "none"
print(
    "profile result schema: OK "
    f"(lang={data['lang']}, hot={len(data['hot'])}, pick={pick})"
)

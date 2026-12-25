import json
import sys

import jsonschema

if len(sys.argv) != 3:
    print("usage: validate_analyze.py <analyze-result-schema> <analyze-data.json>", file=sys.stderr)
    sys.exit(2)

schema_path, data_path = sys.argv[1], sys.argv[2]
with open(schema_path, encoding="utf-8") as handle:
    schema = json.load(handle)
with open(data_path, encoding="utf-8") as handle:
    data = json.load(handle)

validator = jsonschema.Draft202012Validator(schema)
errors = sorted(validator.iter_errors(data), key=lambda error: list(error.path))
if errors:
    for error in errors:
        print(f"{data_path}:{error.json_path}: {error.message}", file=sys.stderr)
    sys.exit(1)

print(
    "analyze result schema: OK "
    f"(lang={data['lang']}, units={len(data['units'])}, start_here={len(data['start_here'])})"
)

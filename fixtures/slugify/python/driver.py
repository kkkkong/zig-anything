"""JSONL driver for the original Python slugify fixture.

Protocol (one request/response per line):

  {"id":1,"fn":"slugify","args":[{"t":"string","v":"Hello"}]}
  {"id":1,"ok":{"t":"string","v":"hello"}}
  {"id":2,"err":{"t":"error","name":"TypeError","message":"...","code":null,"fields":{}}}

Keep this driver boring: it must not change behavior. The Zig port speaks the
same protocol.
"""

import json
import sys
from typing import Any

from slugify import slugify

# The protocol is UTF-8 on every platform. Windows does not default to UTF-8
# for console streams, so pin it before reading/writing JSONL.
sys.stdin.reconfigure(encoding="utf-8")
sys.stdout.reconfigure(encoding="utf-8")


def tagged_value(value: Any) -> dict[str, Any]:
    if isinstance(value, str):
        return {"t": "string", "v": value}
    if isinstance(value, bool):
        return {"t": "bool", "v": value}
    if isinstance(value, int):
        return {"t": "int", "v": str(value)}
    return {"t": "opaque", "type": type(value).__name__, "b64": ""}


def decode_arg(value: dict[str, Any]) -> Any:
    tag = value.get("t")
    if tag == "string":
        return value.get("v")
    if tag == "int":
        return int(value.get("v"))
    if tag == "bool":
        return bool(value.get("v"))
    if tag == "null":
        return None
    return value.get("v")


def error_value(error: BaseException) -> dict[str, Any]:
    return {
        "t": "error",
        "name": type(error).__name__,
        "message": str(error),
        "code": None,
        "fields": {},
    }


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue

        request = json.loads(line)
        request_id = request.get("id")
        response: dict[str, Any] = {"id": request_id}

        try:
            function = request.get("fn")
            if function == "ping":
                response["ok"] = tagged_value("pong")
            elif function == "slugify":
                args = [decode_arg(value) for value in request.get("args", [])]
                result = slugify(*args)
                response["ok"] = tagged_value(result)
            else:
                raise ValueError(f"unsupported function: {function}")
        except BaseException as error:  # Match the host's observable error shape.
            response["err"] = error_value(error)

        sys.stdout.write(json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()

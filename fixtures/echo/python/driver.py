"""Minimal echo JSONL driver used by the generic fuzz fixture."""

import json
import sys

sys.stdin.reconfigure(encoding="utf-8")
sys.stdout.reconfigure(encoding="utf-8")


def error_value(error: BaseException) -> dict:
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
        response = {"id": request_id}
        try:
            function = request.get("fn")
            if function == "ping":
                response["ok"] = {"t": "string", "v": "pong"}
            elif function == "echo":
                args = request.get("args")
                if not isinstance(args, list) or len(args) == 0:
                    raise TypeError("echo() missing 1 required positional argument: 'value'")
                value = args[0]
                if not isinstance(value, dict):
                    raise TypeError("echo expects tagged value")
                response["ok"] = value
            else:
                raise ValueError(f"unsupported function: {function}")
        except BaseException as error:
            response["err"] = error_value(error)
        sys.stdout.write(json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()

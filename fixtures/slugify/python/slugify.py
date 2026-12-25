"""Deterministic slugify fixture for the zig-anything Python loop.

This is intentionally not a full Unicode slugifier. It defines a small,
byte-observable contract that is easy to mirror in Zig:

1. Drop every non-ASCII character (Python: encode ascii/ignore).
2. Lowercase ASCII letters.
3. Keep ASCII letters and digits.
4. Replace every non-empty run of other characters with one '-'.
5. Strip leading/trailing '-'.
"""


def slugify(value: str) -> str:
    if not isinstance(value, str):
        raise TypeError("slugify expects str")

    ascii_value = value.encode("ascii", "ignore").decode("ascii").lower()
    out: list[str] = []
    last_dash = False

    for ch in ascii_value:
        if ("a" <= ch <= "z") or ("0" <= ch <= "9"):
            out.append(ch)
            last_dash = False
        elif out and not last_dash:
            out.append("-")
            last_dash = True

    return "".join(out).strip("-")

# echo fixture

Minimal second fixture for PR15 generic fuzzing.

- `python/driver.py` echoes the first tagged argument (`echo`), answers `ping`,
  and mirrors the slugify driver's error style.
- `zig/src/port.zig` is the Zig subprocess port.
- `cases/cases.jsonl` contains string/int/ping/error request cases.

The unit registry exposes:

- `echo` with the **int** generator
- `echo-bool` with the **bool** generator
- `echo-float` with the **float** generator

`echo` and `echo-bool` reuse the same primary inputs and port but have separate
recorded/fuzz/evidence artifact paths (`cases.echo-bool.*`,
`evidence/gate.echo-bool.json`). `echo-float` uses
`cases/cases.echo-float.jsonl` so its recorded cases cover float inputs. They
exist to prove the fuzz generator contract is unit-configured rather than
slugify-specific. Recorded/gate artifacts are optional and can be generated with
the normal tools.

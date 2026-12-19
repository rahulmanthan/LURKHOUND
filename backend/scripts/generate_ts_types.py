"""
Generate the frontend's TypeScript types from the backend's API models.

    python backend/scripts/generate_ts_types.py           # write frontend-next/src/types/api.generated.ts
    python backend/scripts/generate_ts_types.py --check   # exit 1 if the file is out of date (used by CI/tests)

Rules: a field with a default becomes optional (`name?:`); Optional[X] adds `| null`;
Literal becomes a union of strings; Dict[str, X] becomes Record<string, X>; nested models
are emitted as their own named types. Field descriptions become doc comments.
"""
import json
import os
import sys
import types
import typing
from typing import Any, Dict, List

from pydantic import BaseModel

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import schemas  # noqa: E402

OUT = os.path.normpath(os.path.join(HERE, "..", "..", "frontend-next", "src", "types", "api.generated.ts"))
HEADER = """// AUTO-GENERATED from backend/schemas.py by backend/scripts/generate_ts_types.py.
// Do not edit by hand: change the Pydantic models, then run
//     python backend/scripts/generate_ts_types.py
// A backend test fails when this file is out of date.
/* eslint-disable */
"""


def _ts(t: Any, queue: List[type]) -> str:
    origin, args = typing.get_origin(t), typing.get_args(t)
    if t is Any or t is object:
        return "unknown"
    if t is type(None):
        return "null"
    if t is str:
        return "string"
    if t in (int, float):
        return "number"
    if t is bool:
        return "boolean"
    if isinstance(t, type) and issubclass(t, BaseModel):
        if t not in queue:
            queue.append(t)
        return t.__name__
    if origin is typing.Literal:
        return " | ".join(json.dumps(a) for a in args)
    if origin in (typing.Union, types.UnionType):
        parts = [_ts(a, queue) for a in args if a is not type(None)]
        if type(None) in args:
            parts.append("null")
        return " | ".join(dict.fromkeys(parts))
    if origin in (list, List, typing.Sequence):
        inner = _ts(args[0], queue) if args else "unknown"
        return f"({inner})[]" if "|" in inner else f"{inner}[]"
    if origin in (dict, Dict, typing.Mapping):
        k, v = (args or (str, Any))
        return f"Record<{_ts(k, queue)}, {_ts(v, queue)}>"
    raise TypeError(f"Cannot translate {t!r} to TypeScript")


def _model(m: type, queue: List[type]) -> str:
    lines = []
    if m.__doc__ and m.__doc__.strip() and m.__module__ == schemas.__name__ and m.__doc__ is not BaseModel.__doc__:
        lines.append(f"/** {' '.join(m.__doc__.split())} */")
    lines.append(f"export type {m.__name__} = {{")
    for name, f in m.model_fields.items():
        key = f.alias or name
        if f.description:
            lines.append(f"    /** {f.description} */")
        opt = "" if f.is_required() else "?"
        lines.append(f"    {key}{opt}: {_ts(f.annotation, queue)}")
    lines.append("}")
    return "\n".join(lines)


def render() -> str:
    queue: List[type] = list(schemas.TS_EXPORTS)
    blocks: List[str] = []
    for name, alias in schemas.TS_ALIASES.items():
        blocks.append(f"export type {name} = {_ts(alias, queue)}")
    i = 0
    while i < len(queue):          # nested models are appended to the queue as they are found
        blocks.append(_model(queue[i], queue))
        i += 1
    return HEADER + "\n" + "\n\n".join(blocks) + "\n"


def main(argv: List[str]) -> int:
    text = render()
    if "--check" in argv:
        current = open(OUT, encoding="utf-8").read() if os.path.exists(OUT) else ""
        if current.replace("\r\n", "\n") != text:
            print(f"{OUT} is out of date. Run: python backend/scripts/generate_ts_types.py")
            return 1
        print("TypeScript types are up to date.")
        return 0
    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print(f"Wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

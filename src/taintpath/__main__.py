"""CLI for taintpath."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import analyze, parse, render_text, scan_path


DEMO_TAINT = """# web request parameter flows to a shell exec
SOURCE req <- user
ASSIGN name <- req
ASSIGN cmd <- name
SINK cmd -> exec
SANITIZE cmd
SINK cmd -> exec
"""


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="taintpath", description="Source-to-sink taint path tracer")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("analyze")
    s.add_argument("file")
    s.add_argument("--format", choices=("text", "json"), default="text")
    d = sub.add_parser("demo")
    d.add_argument("--dir", required=True)
    d.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.cmd == "demo":
        os.makedirs(args.dir, exist_ok=True)
        target = os.path.join(args.dir, "flow.taint")
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(DEMO_TAINT)
        args.file = target

    try:
        with open(args.file, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    rep = analyze(parse(text))
    if args.format == "json":
        print(json.dumps(rep.as_dict(), ensure_ascii=False, indent=2))
    else:
        print(render_text(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main())

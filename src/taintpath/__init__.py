"""taintpath - trace taint flow from sources to sinks in a simple dataflow model.

Input DSL (one statement per line):
  SOURCE <var> <- <kind>        # untrusted input enters var
  ASSIGN <dst> <- <src>         # taint propagates
  SANITIZE <var>                # taint removed (validated/escaped)
  SINK <var> -> <sink_name>     # tainted var reaches a sensitive sink
Produces full source-to-sink paths with every hop cited by line number.
Zero dependencies; deterministic; text and JSON share one Report.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Statement:
    line: int
    op: str
    a: str
    b: str = ""


LINE_RE = re.compile(
    r"^\s*(SOURCE|ASSIGN|SANITIZE|SINK)\s+(\w+)\s*(?:<-\s*(\w+)|->\s*(\w+))?", re.I
)


def parse(text: str) -> list[Statement]:
    out: list[Statement] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = LINE_RE.match(line)
        if not m:
            continue
        op = m.group(1).upper()
        a = m.group(2)
        b = m.group(3) or m.group(4) or ""
        out.append(Statement(lineno, op, a, b))
    return out


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    sink: str
    var: str
    path: tuple[tuple[int, str], ...]  # (line, description)
    source_kind: str

    def as_dict(self) -> dict:
        return {"rule": self.rule, "severity": self.severity, "sink": self.sink,
                "var": self.var, "source_kind": self.source_kind,
                "path": [{"line": ln, "step": d} for ln, d in self.path]}


@dataclass
class Report:
    statements: int = 0
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"statements": self.statements, "finding_count": len(self.findings),
                "findings": [f.as_dict() for f in self.findings], "notes": self.notes}


def analyze(stmts: list[Statement]) -> Report:
    """Forward dataflow: track taint provenance and emit full paths at sinks."""
    rep = Report(statements=len(stmts))
    # var -> list of (source_kind, path-so-far)
    tainted: dict[str, list[tuple[str, tuple[tuple[int, str], ...]]]] = {}
    for st in stmts:
        if st.op == "SOURCE":
            tainted[st.a] = [(st.b or "input", ((st.line, f"SOURCE {st.a}<-{st.b or 'input'}"),))]
        elif st.op == "ASSIGN":
            if st.b in tainted:
                paths = []
                for kind, p in tainted[st.b]:
                    paths.append((kind, p + ((st.line, f"ASSIGN {st.a}<-{st.b}"),)))
                tainted[st.a] = paths
            else:
                tainted.pop(st.a, None)  # overwrite with clean value clears taint
        elif st.op == "SANITIZE":
            tainted.pop(st.a, None)
        elif st.op == "SINK":
            if st.a in tainted:
                for kind, p in tainted[st.a]:
                    full = p + ((st.line, f"SINK {st.a}->{st.b}"),)
                    sev = "critical" if st.b.lower() in {"exec", "eval", "sink", "shell"} else "high"
                    rep.findings.append(Finding("TP001", sev, st.b, st.a, full, kind))
    if not rep.findings:
        rep.notes.append("no tainted value reached a sink; unmodeled flows (aliases, reflection) are invisible")
    else:
        rep.notes.append("paths are from the declared DSL only; each hop cites its statement line")
    return rep


def render_text(rep: Report) -> str:
    lines = ["taintpath report", f"  statements : {rep.statements}",
             f"  findings   : {len(rep.findings)}"]
    for f in rep.findings:
        lines.append(f"  [{f.severity:<8}] {f.rule} {f.var} -> {f.sink} (source={f.source_kind})")
        for ln, step in f.path:
            lines.append(f"             L{ln}: {step}")
    for n in rep.notes:
        lines.append(f"  note: {n}")
    return "\n".join(lines)


def scan_path(root: str) -> Report:
    """Scan .taint DSL files under root and merge their reports."""
    total = Report()
    paths: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in {".git", "__pycache__", ".venv"}]
        for name in filenames:
            if name.lower().endswith(".taint"):
                paths.append(os.path.join(dirpath, name))
    for path in sorted(paths):
        try:
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
        except OSError:
            continue
        sub = analyze(parse(text))
        total.statements += sub.statements
        total.findings.extend(sub.findings)
    if not paths:
        total.notes.append("no .taint files found; create one with SOURCE/ASSIGN/SINK statements")
    elif not total.findings:
        total.notes.append("no tainted value reached a sink across all files")
    return total

import json
import subprocess
import sys

from taintpath import analyze, parse, render_text, scan_path


FLOW = """SOURCE req <- user
ASSIGN name <- req
SINK name -> exec
"""


def test_parse_statements():
    st = parse(FLOW)
    assert len(st) == 3
    assert st[0].op == "SOURCE" and st[0].a == "req" and st[0].b == "user"
    assert st[2].op == "SINK" and st[2].b == "exec"


def test_parse_ignores_comments():
    assert parse("# comment\n\nSOURCE x <- user\n") and len(parse("# c\nSOURCE x <- u\n")) == 1


def test_full_path_cited():
    rep = analyze(parse(FLOW))
    assert len(rep.findings) == 1
    f = rep.findings[0]
    assert [ln for ln, _ in f.path] == [1, 2, 3]
    assert f.severity == "critical" and f.sink == "exec"


def test_sanitize_breaks_flow():
    flow = FLOW.replace("SINK name -> exec", "SANITIZE name\nSINK name -> exec")
    rep = analyze(parse(flow))
    assert rep.findings == []


def test_clean_assignment_clears_taint():
    flow = "SOURCE x <- user\nASSIGN x <- const\nSINK x -> exec\n"
    assert analyze(parse(flow)).findings == []


def test_high_severity_for_non_exec_sink():
    rep = analyze(parse("SOURCE x <- user\nSINK x -> log\n"))
    assert rep.findings[0].severity == "high"


def test_empty_honest_note():
    rep = analyze([])
    assert rep.findings == []
    assert "unmodeled flows" in " ".join(rep.notes)


def test_two_formats(tmp_path):
    rep = analyze(parse(FLOW))
    data = rep.as_dict()
    text = render_text(rep)
    assert str(data["finding_count"]) in text
    for step in data["findings"][0]["path"]:
        assert f"L{step['line']}" in text


def test_scan_path_and_cli(tmp_path):
    (tmp_path / "f.taint").write_text(FLOW, encoding="utf-8")
    rep = scan_path(str(tmp_path))
    assert rep.findings
    out = tmp_path / "demo"
    j = subprocess.run([sys.executable, "-m", "taintpath", "demo", "--dir", str(out), "--format", "json"],
                       capture_output=True, text=True)
    assert j.returncode == 0
    payload = json.loads(j.stdout)
    assert payload["finding_count"] == 1  # sanitized sink + clean source: only one real finding

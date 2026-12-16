import json

from guardbench import EvidenceLog, verify_chain
from guardbench.cli import main


def _log(path, n=3):
    log = EvidenceLog(path)
    for i in range(n):
        log.write(principal="user:a", agent="agent:x", stage="input", decision="allow", reason=str(i))
    return log


def test_intact_chain_verifies(tmp_path):
    path = tmp_path / "e.jsonl"
    log = _log(path)
    assert verify_chain(path, log.head) == (True, "3 records verified")


def test_edited_record_is_detected(tmp_path):
    path = tmp_path / "e.jsonl"
    _log(path)
    lines = path.read_text().splitlines()
    record = json.loads(lines[1])
    record["decision"] = "block"
    path.write_text("\n".join([lines[0], json.dumps(record), lines[2]]) + "\n")
    ok, message = verify_chain(path)
    assert not ok and "record 2" in message


def test_deleted_middle_record_is_detected(tmp_path):
    path = tmp_path / "e.jsonl"
    _log(path)
    lines = path.read_text().splitlines()
    path.write_text("\n".join([lines[0], lines[2]]) + "\n")
    assert not verify_chain(path)[0]


def test_truncation_needs_the_anchored_head(tmp_path):
    path = tmp_path / "e.jsonl"
    log = _log(path)
    lines = path.read_text().splitlines()
    path.write_text("\n".join(lines[:2]) + "\n")
    assert verify_chain(path)[0]  # the remaining chain is internally consistent
    assert not verify_chain(path, log.head)[0]  # the anchor exposes the missing record


def test_log_resumes_from_existing_file(tmp_path):
    path = tmp_path / "e.jsonl"
    _log(path, 2)
    EvidenceLog(path).write(principal="user:a", agent="agent:x", stage="output", decision="block")
    assert verify_chain(path)[0]


def test_log_resumes_from_a_file_without_a_final_line_break(tmp_path):
    path = tmp_path / "e.jsonl"
    _log(path, 2)
    for ending in ("", "\r\n"):
        path.write_bytes(path.read_bytes().rstrip(b"\r\n") + ending.encode())
        log = EvidenceLog(path)
        log.write(principal="user:a", agent="agent:x", stage="output", decision="block")
        log.write(principal="user:a", agent="agent:x", stage="output", decision="allow")
        count = len(path.read_text().splitlines())
        assert verify_chain(path, log.head) == (True, f"{count} records verified")
    assert count == 6
    assert "\n\n" not in path.read_text()


def test_log_adds_no_line_break_to_a_complete_file(tmp_path):
    path = tmp_path / "e.jsonl"
    _log(path, 2)
    before = path.read_text()
    record = EvidenceLog(path).write(principal="user:a", agent="agent:x", stage="output", decision="block")
    assert path.read_text() == before + json.dumps(record) + "\n"


def test_cli_verify_log(tmp_path, capsys):
    path = tmp_path / "e.jsonl"
    _log(path)
    assert main(["verify-log", str(path)]) == 0
    assert capsys.readouterr().out.startswith("OK")


def test_line_that_is_not_json_is_a_finding(tmp_path):
    path = tmp_path / "e.jsonl"
    _log(path)
    lines = path.read_text().splitlines()
    path.write_text("\n".join([lines[0], lines[1][:40], lines[2]]) + "\n")
    assert verify_chain(path) == (False, "record 2: the line is not a JSON object")


def test_line_that_is_not_an_object_is_a_finding(tmp_path):
    path = tmp_path / "e.jsonl"
    path.write_text('["allow"]\n')
    assert verify_chain(path) == (False, "record 1: the line is not a JSON object")


def test_empty_line_is_a_finding(tmp_path):
    path = tmp_path / "e.jsonl"
    _log(path)
    lines = path.read_text().splitlines()
    path.write_text("\n".join([lines[0], "", lines[1], lines[2]]) + "\n")
    assert verify_chain(path) == (False, "record 2: the line is empty")


def test_record_without_a_hash_is_a_finding(tmp_path):
    path = tmp_path / "e.jsonl"
    _log(path, 1)
    record = json.loads(path.read_text())
    for value in (None, 5):
        changed = {k: v for k, v in record.items() if k != "hash"}
        if value is not None:
            changed["hash"] = value
        path.write_text(json.dumps(changed) + "\n")
        assert verify_chain(path) == (False, "record 1: has no hash")


def test_log_does_not_resume_from_a_broken_last_line(tmp_path):
    path = tmp_path / "e.jsonl"
    _log(path, 2)
    before = path.read_text()
    for tail in ('{"decision": "allow"', '{"decision": "allow"}', "[]"):
        path.write_text(before + tail + "\n")
        try:
            EvidenceLog(path)
        except ValueError as error:
            assert "line 3 is not a record with a hash" in str(error)
        else:
            raise AssertionError(f"resumed from {tail!r}")
        assert path.read_text() == before + tail + "\n"


def test_cli_verify_log_reports_a_broken_line(tmp_path, capsys):
    path = tmp_path / "e.jsonl"
    _log(path)
    path.write_text(path.read_text() + "not a record\n")
    assert main(["verify-log", str(path)]) == 1
    assert capsys.readouterr().out == "TAMPERED: record 4: the line is not a JSON object\n"


def test_cli_verify_log_missing_file(tmp_path, capsys):
    path = tmp_path / "missing.jsonl"
    assert main(["verify-log", str(path)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == f"cannot read log {path}: No such file or directory\n"


def test_cli_verify_log_directory(tmp_path, capsys):
    assert main(["verify-log", str(tmp_path)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith(f"cannot read log {tmp_path}: ")


def test_cli_verify_log_file_that_is_not_utf8(tmp_path, capsys):
    path = tmp_path / "e.jsonl"
    path.write_bytes(b"\xff\xfe\x00")
    assert main(["verify-log", str(path)]) == 2
    assert capsys.readouterr().err == f"cannot read log {path}: the file is not UTF-8 text\n"

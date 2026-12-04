"""Unit tests for emberpool.trace_export: hash-chained trace export."""

from __future__ import annotations

import hashlib
import hmac
import json

import pytest

import emberpool
from emberpool import VerifyResult, export_jsonl, verify_jsonl
from emberpool import trace_export as te
from emberpool._types import ConnEvent, DnsEvent, Trace

RUN = "run-0001"
KEY = b"k" * 32


def sample_trace(complete: bool = True) -> Trace:
    return Trace(
        events=(
            DnsEvent(1.25, "vm1", "pypi.org", ("151.101.0.223",)),
            ConnEvent(1.5, "vm1", "151.101.0.223", 443, "tcp", "pypi.org", "allowed"),
            DnsEvent(2.0, "vm1", "evil.example", None),
            ConnEvent(2.5, "vm1", "10.0.0.9", 80, "tcp", None, "dropped"),
        ),
        complete=complete,
    )


def lines_of(text: str) -> list[str]:
    return text[:-1].split("\n")


def join(lines: list[str]) -> str:
    return "\n".join(lines) + "\n"


def canon(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def fail(text: str | bytes, reason: str, *, run_id: str = RUN, key: bytes | None = None) -> None:
    res = verify_jsonl(text, run_id=run_id, key=key)
    assert res == VerifyResult(False, 0, False, reason)


# --------------------------------------------------------------------------
# Round trips
# --------------------------------------------------------------------------


def test_public_names():
    assert emberpool.export_jsonl is export_jsonl
    assert emberpool.verify_jsonl is verify_jsonl
    assert emberpool.VerifyResult is VerifyResult


@pytest.mark.parametrize("key", [None, KEY])
def test_round_trip(key):
    text = export_jsonl(sample_trace(), run_id=RUN, key=key)
    assert verify_jsonl(text, run_id=RUN, key=key) == VerifyResult(True, 4, True, "ok")
    assert verify_jsonl(text.encode(), run_id=RUN, key=key).ok


@pytest.mark.parametrize("key", [None, KEY])
def test_empty_trace(key):
    text = export_jsonl(Trace(), run_id=RUN, key=key)
    assert len(lines_of(text)) == 2
    assert verify_jsonl(text, run_id=RUN, key=key) == VerifyResult(True, 0, True, "ok")


def test_layout():
    lines = [json.loads(x) for x in lines_of(export_jsonl(sample_trace(), run_id=RUN, key=KEY))]
    assert lines[0] == {"schema": "emberpool-trace-export/1"}
    events = sample_trace().events
    for i, obj in enumerate(lines[1:-1]):
        assert obj.keys() == {"seq", "event", "prev", "hash"}
        assert obj["seq"] == i
        assert obj["event"] == events[i].to_dict()
    assert lines[2]["prev"] == lines[1]["hash"]
    end = lines[-1]
    assert end.keys() == {"type", "count", "complete", "head", "hmac"}
    assert end["type"] == "end" and end["count"] == 4 and end["complete"] is True
    assert "hmac" not in json.loads(lines_of(export_jsonl(sample_trace(), run_id=RUN))[-1])


def test_chain_matches_documented_formula():
    text = export_jsonl(sample_trace(), run_id=RUN, key=KEY)
    lines = [json.loads(x) for x in lines_of(text)]
    prev = hashlib.sha256(b"emberpool-trace-v1" + RUN.encode()).digest()
    for obj in lines[1:-1]:
        assert obj["prev"] == prev.hex()
        body = canon({"seq": obj["seq"], "run_id": RUN, "event": obj["event"]}).encode()
        prev = hashlib.sha256(prev + body).digest()
        assert obj["hash"] == prev.hex()
    end = lines[-1]
    head = hashlib.sha256(
        prev + canon({"type": "end", "count": 4, "complete": True, "run_id": RUN}).encode()
    ).digest()
    assert end["head"] == head.hex()
    assert end["hmac"] == hmac.new(KEY, head, hashlib.sha256).hexdigest()


def test_incomplete_trace():
    text = export_jsonl(sample_trace(complete=False), run_id=RUN, key=KEY)
    assert json.loads(lines_of(text)[-1])["complete"] is False
    assert verify_jsonl(text, run_id=RUN, key=KEY) == VerifyResult(True, 4, False, "ok")


def test_golden_output_is_stable():
    trace = Trace(events=(DnsEvent(1.25, "vm1", "pypi.org", ("151.101.0.223",)),))
    a = export_jsonl(trace, run_id=RUN, key=KEY)
    assert a == export_jsonl(trace, run_id=RUN, key=KEY)
    assert a == GOLDEN_FULL


# Computed once from the documented formula and pinned: any change to the
# format, the canonical JSON or the chain changes this text.
GOLDEN_FULL = (
    '{"schema":"emberpool-trace-export/1"}\n'
    '{"event":{"answers":["151.101.0.223"],"name":"pypi.org","rcode":"NOERROR","time":1.25,"type":"dns",'
    '"vm_id":"vm1"},"hash":"8a31a2d7600c8c54011f21bc021e93f2df2c03b9a3274e642f5203ae5b9678be","prev":"7101be2630e5301901b674cc9dc0dd360290d2a8d642c1c03f291b0892f7f1c9","seq":0}\n'
    '{"complete":true,"count":1,"head":"3c4140b34034ef280451b170e9ebc7abf146015216ea69386fe250386d9e48f1","hmac":"7cbf3acce28099e24c0ffbab195cea8e7bd2acc3f6d619871335a86bd8476a65","type":"end"}\n'
)


# --------------------------------------------------------------------------
# Tampering
# --------------------------------------------------------------------------


@pytest.fixture
def exported() -> list[str]:
    return lines_of(export_jsonl(sample_trace(), run_id=RUN, key=KEY))


def edit_event(line: str, **changes) -> str:
    obj = json.loads(line)
    obj["event"].update(changes)
    return canon(obj)


def test_event_changed(exported):
    exported[2] = edit_event(exported[2], verdict="dropped")
    fail(join(exported), "broken chain", key=KEY)


def test_event_changed_and_rehashed_without_key():
    # An editor who recomputes the chain still fails without the key.
    trace = sample_trace()
    edited = Trace(events=(trace.events[0], trace.events[2]), complete=True)
    forged = lines_of(export_jsonl(edited, run_id=RUN))
    forged[-1] = forged[-1][:-1] + ',"hmac":"' + "0" * 64 + '"}'
    forged[-1] = canon(json.loads(forged[-1]))
    fail(join(forged), "hmac mismatch", key=KEY)


def test_event_removed(exported):
    del exported[2]
    fail(join(exported), "bad sequence", key=KEY)


def test_event_removed_with_seq_renumbered(exported):
    del exported[2]
    for i in (2, 3):
        obj = json.loads(exported[i])
        obj["seq"] = i - 1
        exported[i] = canon(obj)
    fail(join(exported), "broken chain", key=KEY)


def test_last_event_removed(exported):
    del exported[4]
    fail(join(exported), "count mismatch", key=KEY)


def test_event_inserted(exported):
    exported.insert(2, exported[1])
    fail(join(exported), "bad sequence", key=KEY)


def test_event_inserted_with_seq_fixed(exported):
    extra = json.loads(exported[1])
    extra["seq"] = 1
    exported.insert(2, canon(extra))
    fail(join(exported), "broken chain", key=KEY)


def test_events_reordered(exported):
    exported[1], exported[2] = exported[2], exported[1]
    fail(join(exported), "bad sequence", key=KEY)


def test_events_reordered_with_seq_swapped(exported):
    a, b = json.loads(exported[1]), json.loads(exported[2])
    a["seq"], b["seq"] = 1, 0
    exported[1], exported[2] = canon(b), canon(a)
    fail(join(exported), "broken chain", key=KEY)


def test_end_complete_flipped():
    lines = lines_of(export_jsonl(sample_trace(complete=False), run_id=RUN, key=KEY))
    end = json.loads(lines[-1])
    end["complete"] = True
    lines[-1] = canon(end)
    fail(join(lines), "head mismatch", key=KEY)


def test_end_count_changed(exported):
    end = json.loads(exported[-1])
    end["count"] = 3
    exported[-1] = canon(end)
    fail(join(exported), "count mismatch", key=KEY)


def test_end_head_changed(exported):
    end = json.loads(exported[-1])
    end["head"] = "0" * 64
    exported[-1] = canon(end)
    fail(join(exported), "head mismatch", key=KEY)


def test_end_dropped(exported):
    fail(join(exported[:-1]), "missing end line", key=KEY)


def test_line_after_end(exported):
    fail(join(exported + [exported[1]]), "bad end line", key=KEY)


def test_hmac_removed(exported):
    end = json.loads(exported[-1])
    del end["hmac"]
    exported[-1] = canon(end)
    fail(join(exported), "missing hmac", key=KEY)


def test_wrong_key(exported):
    fail(join(exported), "hmac mismatch", key=b"x" * 32)


def test_hmac_but_no_key(exported):
    fail(join(exported), "unexpected hmac")


def test_wrong_run_id(exported):
    fail(join(exported), "broken chain", run_id="run-0002", key=KEY)


def test_wrong_run_id_empty_trace():
    text = export_jsonl(Trace(), run_id=RUN, key=KEY)
    fail(text, "head mismatch", run_id="run-0002", key=KEY)


def test_schema_line_changed(exported):
    exported[0] = '{"schema":"emberpool-trace-export/2"}'
    fail(join(exported), "bad schema line", key=KEY)


def test_non_canonical_event_rejected(exported):
    # The event's IP written in a non-canonical form is not what a Trace emits.
    exported[2] = edit_event(exported[2], dst_ip="151.101.000.223")
    fail(join(exported), "bad event line", key=KEY)


def test_extra_key_rejected(exported):
    obj = json.loads(exported[1])
    obj["note"] = "x"
    exported[1] = canon(obj)
    fail(join(exported), "bad event line", key=KEY)


def test_whitespace_rejected(exported):
    exported[1] = exported[1].replace(":", ": ", 1)
    fail(join(exported), "malformed", key=KEY)


# --------------------------------------------------------------------------
# Hostile input
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text, reason",
    [
        ("", "malformed"),
        ("\n", "missing end line"),
        ("not json\n{}\n", "malformed"),
        ("[]\n{}\n", "malformed"),
        ('{"schema":"emberpool-trace-export/1"}', "malformed"),  # no final newline
        ('{"schema":"emberpool-trace-export/1"}\n', "missing end line"),
        ('{"schema":"emberpool-trace-export/1","schema":"emberpool-trace-export/1"}\n{}\n', "malformed"),
        ('{"schema":"emberpool-trace-export/1"}\n{"seq":NaN}\n', "malformed"),
        ('{"schema":"emberpool-trace-export/1"}\n{"seq":Infinity}\n', "malformed"),
        ('{"schema":"emberpool-trace-export/1"}\n' + "[" * 4000 + "]" * 4000 + "\n", "malformed"),
        ('{"schema":"emberpool-trace-export/1"}\n{"seq":' + "9" * 5000 + "}\n", "malformed"),
        ('{"schema":"emberpool-trace-export/1"}\n{"seq":true,"event":{},"prev":"","hash":""}\n', "malformed"),
        ('{"schema":"emberpool-trace-export/1"}\n\n', "malformed"),
    ],
)
def test_hostile_text(text, reason):
    fail(text, reason, key=KEY)


def test_duplicate_key_in_end(exported):
    exported[-1] = exported[-1][:-1] + ',"count":4}'
    fail(join(exported), "malformed", key=KEY)


def test_bad_types_in_canonical_lines(exported):
    obj = json.loads(exported[1])
    obj["seq"] = True
    exported[1] = canon(obj)
    fail(join(exported), "bad sequence", key=KEY)
    obj["seq"] = 0
    obj["event"] = "x"
    exported[1] = canon(obj)
    fail(join(exported), "bad event line", key=KEY)


def test_invalid_utf8():
    fail(b'{"schema":"\xff"}\n', "malformed")


def test_not_text():
    fail(12345, "malformed")  # type: ignore[arg-type]


def test_oversized(monkeypatch):
    text = export_jsonl(Trace(), run_id=RUN)
    monkeypatch.setattr(te, "MAX_EXPORT_BYTES", 100)
    fail(text + " " * 100, "too large")
    fail((text + " " * 100).encode(), "too large")


def test_too_many_lines(monkeypatch):
    text = export_jsonl(sample_trace(), run_id=RUN)
    monkeypatch.setattr(te, "MAX_EXPORT_LINES", 3)
    fail(text, "too many lines")


def test_line_too_long():
    fail('{"schema":"' + "a" * 9000 + '"}\n{}\n', "too large")


# --------------------------------------------------------------------------
# Caller errors
# --------------------------------------------------------------------------


@pytest.mark.parametrize("run_id", ["", "-x", "a b", "a/b", "x" * 129, "é", 5, None])
def test_bad_run_id(run_id):
    with pytest.raises(ValueError):
        export_jsonl(Trace(), run_id=run_id)
    with pytest.raises(ValueError):
        verify_jsonl("", run_id=run_id)


@pytest.mark.parametrize("key, exc", [("k" * 32, TypeError), (b"short", ValueError), (b"x" * 1025, ValueError)])
def test_bad_key(key, exc):
    with pytest.raises(exc):
        export_jsonl(Trace(), run_id=RUN, key=key)
    with pytest.raises(exc):
        verify_jsonl("", run_id=RUN, key=key)


def test_not_a_trace():
    with pytest.raises(TypeError):
        export_jsonl({"events": []}, run_id=RUN)  # type: ignore[arg-type]


def test_export_refuses_too_many_events(monkeypatch):
    monkeypatch.setattr(te, "MAX_EXPORT_LINES", 4)
    with pytest.raises(ValueError):
        export_jsonl(sample_trace(), run_id=RUN)


def test_largest_event_fits_a_line():
    # Longest DNS name (1024 chars that JSON escaping doubles) and far more
    # answers than the resolver returns still fit in one line.
    name = '"\\' * 512
    answers = tuple(f"2001:db8:ffff:ffff:ffff:ffff:ffff:{i:x}" for i in range(64))
    trace = Trace(events=(DnsEvent(1e300, "a" * 32, name, answers),))
    text = export_jsonl(trace, run_id="r" * 128, key=KEY)
    assert max(len(x.encode()) for x in lines_of(text)) <= te.MAX_LINE_BYTES
    assert verify_jsonl(text, run_id="r" * 128, key=KEY).ok

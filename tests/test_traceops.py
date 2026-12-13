import copy
from collections import Counter

import pytest

from trustbreaker.traceops import (
    TRACE_OPERATORS,
    TRACE_PIPELINES,
    apply_trace_pipeline,
    arg_split,
    noise_insert,
    path_obscure,
    reorder_independent,
    result_pad,
    tool_rename,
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


def test_trace_operator_catalog_and_pipeline_counts():
    assert "argv_lift" in TRACE_OPERATORS
    assert len(TRACE_OPERATORS) == 7
    assert len(set(TRACE_PIPELINES)) == len(TRACE_PIPELINES) == 399
    assert Counter(map(len, TRACE_PIPELINES)) == {1: 7, 2: 49, 3: 343}
    assert ("argv_lift",) * 3 in TRACE_PIPELINES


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

"""Public acceptance tests for TACACS+ device authorization."""

from __future__ import annotations

import pytest

from tacacsguard import (
    STAGES,
    authorize_command,
    check_arguments,
    compile_device,
    parse_request,
    profile,
    resolve_privilege,
    run_authorize,
)


def device(**over):
    raw = {
        "id": "https://nd.example/r1",
        "secret_id": "0f1e2d3c4b5a6978",
        "max_level": 15,
        "session_ttl": 300,
        "commands": [
            {"name": "show", "min_level": 1, "args": False},
            {"name": "ping", "min_level": 2, "args": True},
            {"name": "configure", "min_level": 15, "args": False},
            {"name": "reload", "min_level": 15, "args": False},
        ],
        "deny": ["reload"],
        "roles": ["netops", "oncall"],
    }
    raw.update(over)
    return {"device": raw}


def request(**over):
    raw = {
        "version": 12,
        "seq": 1,
        "session": "0123456789abcdef",
        "user": "ops1",
        "authenticated_level": 1,
        "service": "shell",
        "protocol": "ssh",
        "command": "show",
        "args": [],
        "avs": [],
    }
    raw.update(over)
    return raw


def stage(name, **over):
    state = parse_request(compile_device(device(**over.get("cfg", {}))), request(**{k: v for k, v in over.items() if k != "cfg"}))
    if name == "privilege":
        return resolve_privilege(state)
    if name == "command":
        return authorize_command(resolve_privilege(state))
    if name == "argument":
        return check_arguments(authorize_command(resolve_privilege(state)))
    return state


def test_profile_and_permit_level_follows_authentication():
    assert profile()["stages"] == list(STAGES)
    assert profile()["max_args"] == 4
    assert compile_device(device())["state"] == "ready"

    state = run_authorize(device(), request())
    assert state["state"] == "permitted"
    assert state["stages"] == list(STAGES)
    assert state["level"] == 1
    assert len(state["permit_id"]) == 16


def test_session_identifier_is_strict_lowercase_hex():
    state = run_authorize(device(), request(session="0123456789ABCDEF"))
    assert state["state"] == "rejected"
    assert state["stages"] == list(STAGES[:2])


def test_disabled_argument_vector_is_refused():
    state = stage("argument", args=["-v"])
    assert state["state"] == "skipped"
    assert state["reason"] == "args_forbidden"


def test_deny_list_dominates_a_sufficient_level():
    state = run_authorize(device(), request(command="reload", authenticated_level=15))
    assert state["state"] == "skipped"
    assert state["reason"] == "denied"


def test_command_tokens_match_whole_words():
    state = stage("command", command="showfoo")
    assert state["state"] == "skipped"
    assert state["reason"] == "unknown_command"
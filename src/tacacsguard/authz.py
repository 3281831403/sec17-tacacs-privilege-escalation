"""TACACS+ style device authorization.

Six ordered stages: envelope, identity, privilege, command, argument, verdict.
A refusal is terminal: later stages never run and never expose a permit.
"""

from __future__ import annotations

import hashlib
import json
import re

__all__ = (
    "ERROR",
    "STAGES",
    "profile",
    "compile_device",
    "parse_request",
    "resolve_privilege",
    "authorize_command",
    "check_arguments",
    "decide",
    "run_authorize",
)

ERROR = "invalid authorization exchange"
STAGES = ("envelope", "identity", "privilege", "command", "argument", "verdict")
VERSION = 12
MAX_AVS = 6
MAX_ARGS = 4
MAX_ARG_LEN = 32
MAX_LEVEL = 15
AV_NAMES = ("priv-lvl", "timeout", "roles")
SERVICES = ("shell", "ppp")
PROTOCOLS = ("ssh", "telnet")
METACHARS = ("|", "&", ";", "$", "`", "(", ")", "<", ">", " ", "\t")
SESSION = re.compile(r"^[0-9a-f]{16}$")
USER = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,31}$")
COMMAND = re.compile(r"^[a-z][a-z0-9-]{0,15}$")
SECRET = re.compile(r"^[0-9a-f]{16,64}$")
CARRY = ("device", "secret", "ceiling", "ttl", "commands", "deny", "roles")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason, **extra):
    body = {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }
    body.update(extra)
    return body


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _carry(policy):
    return {
        "device": policy["device"],
        "secret": policy["secret"],
        "ceiling": policy["ceiling"],
        "ttl": policy["ttl"],
        "commands": policy["commands"],
        "deny": policy["deny"],
        "device_roles": policy["roles"],
    }


def profile():
    """Report the stage order and the fixed envelope budgets."""
    return {
        "stages": list(STAGES),
        "version": VERSION,
        "av_names": list(AV_NAMES),
        "max_avs": MAX_AVS,
        "max_args": MAX_ARGS,
        "max_level": MAX_LEVEL,
    }


def compile_device(document):
    """Validate the device policy: ceiling, command table, deny list, roles."""
    if not isinstance(document, dict) or set(document) != {"device"}:
        _fail()
    raw = _exact(
        document["device"],
        ("id", "secret_id", "max_level", "session_ttl", "commands", "deny", "roles"),
    )
    ident = _text(raw["id"], 96)
    if not ident.startswith("https://"):
        _fail()
    secret = _text(raw["secret_id"], 64, 16)
    if SECRET.match(secret) is None:
        _fail()
    ceiling = _int(raw["max_level"], 1, MAX_LEVEL)
    ttl = _int(raw["session_ttl"], 30, 900)
    commands = []
    for item in _items(raw["commands"], 1, 8):
        entry = _exact(item, ("name", "min_level", "args"))
        name = _text(entry["name"], 16)
        if COMMAND.match(name) is None:
            _fail()
        if not isinstance(entry["args"], bool):
            _fail()
        if any(name == seen["name"] for seen in commands):
            _fail()
        commands.append(
            {
                "name": name,
                "min_level": _int(entry["min_level"], 1, MAX_LEVEL),
                "args": entry["args"],
            }
        )
    deny = []
    for item in _items(raw["deny"], 0, 4):
        text = _text(item, 16)
        if not any(text == entry["name"] for entry in commands):
            _fail()
        deny.append(text)
    roles = []
    for item in _items(raw["roles"], 0, 4):
        text = _text(item, 16)
        if COMMAND.match(text) is None or text in roles:
            _fail()
        roles.append(text)
    return {
        "state": "ready",
        "stage": "envelope",
        "stages": list(STAGES[:1]),
        "device": ident,
        "secret": secret,
        "ceiling": ceiling,
        "ttl": ttl,
        "commands": commands,
        "deny": deny,
        "roles": roles,
    }


def parse_request(policy, request):
    """Check the exchange envelope and normalize the attribute value pairs."""
    if policy.get("state") != "ready":
        return policy
    raw = _exact(
        request,
        (
            "version",
            "seq",
            "session",
            "user",
            "authenticated_level",
            "service",
            "protocol",
            "command",
            "args",
            "avs",
        ),
    )
    version = _int(raw["version"], 0, 255)
    if version != VERSION:
        _fail()
    seq = _int(raw["seq"], 1, 255)
    if seq % 2 != 1:
        _fail()
    session = _text(raw["session"], 16, 16)
    if SESSION.match(session) is None:
        _fail()
    user = _text(raw["user"], 32)
    if USER.match(user) is None:
        _fail()
    level = _int(raw["authenticated_level"], 0, MAX_LEVEL)
    service = _text(raw["service"], 8)
    if service not in SERVICES:
        _fail()
    protocol = _text(raw["protocol"], 8)
    if protocol not in PROTOCOLS:
        _fail()
    command = _text(raw["command"], 16)
    if COMMAND.match(command) is None:
        _fail()
    args = []
    if not isinstance(raw["args"], list):
        _fail()
    for item in raw["args"]:
        args.append(item)
    avs = []
    counted = {}
    for item in _items(raw["avs"], 0, MAX_AVS):
        entry = _exact(item, ("name", "value"))
        name = _text(entry["name"], 16)
        if name not in AV_NAMES:
            _fail()
        counted[name] = counted.get(name, 0) + 1
        if name in ("priv-lvl", "roles") and counted[name] > 1:
            _fail()
        avs.append({"name": name, "value": _text(entry["value"], 32)})
    state = _carry(policy)
    state.update(
        {
            "state": "parsed",
            "stage": "identity",
            "stages": list(STAGES[:2]),
            "seq": seq,
            "session": session,
            "user": user,
            "authenticated": level,
            "service": service,
            "protocol": protocol,
            "command": command,
            "args": args,
            "avs": avs,
        }
    )
    return state


def resolve_privilege(parsed):
    """Fold the authenticated level, the requested level and the ceiling."""
    if parsed.get("state") != "parsed":
        return parsed
    requested = [item for item in parsed["avs"] if item["name"] == "priv-lvl"]
    wanted = parsed["authenticated"]
    if requested:
        value = requested[0]["value"]
        if not value.isdigit():
            _fail()
        wanted = int(value)
        if wanted > MAX_LEVEL:
            _fail()
        if wanted > parsed["authenticated"]:
            wanted = parsed["authenticated"]
    role_avs = [item for item in parsed["avs"] if item["name"] == "roles"]
    roles = []
    if role_avs:
        for role in role_avs[0]["value"].split(","):
            if role not in parsed["device_roles"]:
                return _skip("privilege", "unknown_role")
            roles.append(role)
    for item in parsed["avs"]:
        if item["name"] == "timeout":
            if not item["value"].isdigit():
                _fail()
            if int(item["value"]) > parsed["ttl"]:
                return _skip("privilege", "timeout_exceeded")
    level = min(parsed["authenticated"], wanted, parsed["ceiling"])
    state = dict(parsed)
    state.update(
        {
            "state": "privileged",
            "stage": "privilege",
            "stages": list(STAGES[:3]),
            "level": level,
            "requested": wanted,
            "roles": roles,
        }
    )
    return state


def authorize_command(privileged):
    """Match the command token exactly, honour the deny list, check the floor."""
    if privileged.get("state") != "privileged":
        return privileged
    name = privileged["command"]
    entry = None
    for candidate in privileged["commands"]:
        if name == candidate["name"]:
            entry = candidate
            break
    if entry is None:
        return _skip("command", "unknown_command")
    if name in privileged["deny"]:
        return _skip("command", "denied")
    if privileged["level"] < entry["min_level"]:
        return _skip("command", "below_level", level=privileged["level"])
    state = dict(privileged)
    state.update(
        {
            "state": "commanded",
            "stage": "command",
            "stages": list(STAGES[:4]),
            "min_level": entry["min_level"],
            "args_allowed": entry["args"],
        }
    )
    return state


def check_arguments(commanded):
    """Enforce the argument budget and the shell metacharacter ban."""
    if commanded.get("state") != "commanded":
        return commanded
    args = commanded["args"]
    if not commanded["args_allowed"] and len(args) > 0:
        return _skip("argument", "args_forbidden")
    if len(args) > MAX_ARGS:
        return _skip("argument", "bad_argument")
    for arg in args:
        if not isinstance(arg, str) or not arg or not arg.isascii() or not arg.isprintable():
            return _skip("argument", "bad_argument")
        for bad in METACHARS:
            if bad in arg:
                return _skip("argument", "bad_argument")
    state = dict(commanded)
    state.update(
        {
            "state": "argumented",
            "stage": "argument",
            "stages": list(STAGES[:5]),
            "argc": len(args),
        }
    )
    return state


def decide(argumented):
    """Issue a content addressed permit for a fully authorized command."""
    if argumented.get("state") != "argumented":
        return argumented
    material = json.dumps(
        {
            "device": argumented["device"],
            "user": argumented["user"],
            "session": argumented["session"],
            "command": argumented["command"],
            "level": argumented["level"],
            "args": argumented["args"],
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    permit = hashlib.sha256((argumented["secret"] + material).encode("utf-8")).hexdigest()
    return {
        "state": "permitted",
        "stage": "verdict",
        "stages": list(STAGES),
        "allowed": True,
        "result": "permit",
        "level": argumented["level"],
        "roles": argumented["roles"],
        "session": argumented["session"],
        "permit_id": permit[:16],
    }


def run_authorize(document, request):
    """Drive envelope, identity, privilege, command, argument and verdict."""
    try:
        policy = compile_device(document)
    except (ValueError, TypeError):
        return _reject("envelope", "malformed_policy")
    try:
        parsed = parse_request(policy, request)
    except (ValueError, TypeError, KeyError):
        return _reject("identity", "malformed_request")
    if parsed.get("state") != "parsed":
        return parsed
    try:
        privileged = resolve_privilege(parsed)
    except (ValueError, TypeError, KeyError):
        return _reject("privilege", "malformed_level")
    if privileged.get("state") != "privileged":
        return privileged
    try:
        commanded = authorize_command(privileged)
    except (ValueError, TypeError, KeyError):
        return _reject("command", "malformed_command")
    if commanded.get("state") != "commanded":
        return commanded
    try:
        argumented = check_arguments(commanded)
    except (ValueError, TypeError, KeyError):
        return _reject("argument", "malformed_argument")
    if argumented.get("state") != "argumented":
        return argumented
    try:
        return decide(argumented)
    except (ValueError, TypeError, KeyError):
        return _reject("verdict", "malformed_verdict")
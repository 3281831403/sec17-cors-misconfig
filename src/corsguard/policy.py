"""CORS policy engine: parse, normalize, match, decide, emit."""

from __future__ import annotations

import re

ERROR = "invalid cors request"
STAGES = ("parse", "normalize", "match", "decide", "emit")
REQUEST_KEYS = ("method", "headers")
POLICY_KEYS = (
    "allow_origins",
    "allow_methods",
    "allow_headers",
    "allow_credentials",
    "max_age",
    "expose",
)
BUNDLE_KEYS = ("request", "policy")
METHODS = ("GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS")
MAX_AGE = 86400
MAX_ORIGIN = 512
HOST = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
HEADER = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")

__all__ = (
    "STAGES",
    "profile",
    "parse_request",
    "normalize_origins",
    "match_rules",
    "decide",
    "emit",
    "run_cors",
)


def _fail():
    raise ValueError(ERROR)


def _result(state, stage, reason, extra=None):
    payload = {
        "state": state,
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "reason": reason,
        "headers": {},
        "audit": [],
    }
    if extra:
        payload.update(extra)
    return payload


def _rejected(stage, reason):
    return _result("rejected", stage, reason)


def _denied(stage, reason):
    return _result("denied", stage, reason)


def profile():
    """Report the stage vocabulary and the policy budgets."""
    return {
        "stages": list(STAGES),
        "methods": list(METHODS),
        "max_age": MAX_AGE,
        "max_origin": MAX_ORIGIN,
        "vary": "origin",
        "wildcard_labels": 1,
    }


def parse_request(request):
    """Collect the origin, method and preflight hints from the request headers."""
    if not isinstance(request, dict) or set(request) != set(REQUEST_KEYS):
        _fail()
    method = request["method"]
    headers = request["headers"]
    if not isinstance(method, str) or method not in METHODS:
        _fail()
    if not isinstance(headers, dict):
        _fail()
    lowered = {}
    for name, value in headers.items():
        if not isinstance(name, str) or not name or name != name.lower():
            _fail()
        if isinstance(value, list):
            if not value or not all(isinstance(item, str) for item in value):
                _fail()
            lowered[name] = list(value)
        elif isinstance(value, str):
            lowered[name] = [value]
        else:
            _fail()
    origins = lowered.get("origin", [])[:1]
    request_method = None
    if "access-control-request-method" in lowered:
        values = lowered["access-control-request-method"]
        if len(values) != 1:
            _fail()
        request_method = values[0]
    requested = []
    if "access-control-request-headers" in lowered:
        values = lowered["access-control-request-headers"]
        if len(values) != 1:
            _fail()
        for piece in values[0].split(","):
            name = piece.strip()
            if name:
                requested.append(name)
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "method": method,
        "origins": origins,
        "request_method": request_method,
        "requested_headers": requested,
        "audit": [],
    }


def _split_origin(origin):
    if not isinstance(origin, str) or not origin or len(origin) > MAX_ORIGIN:
        _fail()
    if "://" not in origin:
        _fail()
    scheme, rest = origin.split("://", 1)
    if not scheme or not rest:
        _fail()
    if "@" in rest or "/" in rest or "?" in rest or "#" in rest:
        _fail()
    host, _, port = rest.partition(":")
    if not host or len(host) > 253:
        _fail()
    if not HOST.match(host.lower()):
        _fail()
    if port:
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            _fail()
    if scheme != "https":
        _fail()
    return scheme, host, port


def _canonical(scheme, host, port):
    canonical_host = host.lower()
    if port == "":
        return "https://%s" % canonical_host
    return "https://%s:%d" % (canonical_host, int(port))


def normalize_origins(parsed):
    """Canonicalize the single origin and refuse null or malformed values."""
    if parsed.get("stage") != "parse":
        return parsed
    origins = parsed["origins"]
    if not origins:
        return _rejected("normalize", "missing_origin")
    if len(origins) != 1:
        return _rejected("normalize", "multiple_origins")
    origin = origins[0]
    if origin.strip() != origin or not origin:
        _fail()
    if origin == "null":
        return _rejected("normalize", "null_origin")
    try:
        scheme, host, port = _split_origin(origin)
    except ValueError:
        return _rejected("normalize", "invalid_origin")
    return {
        "state": "normalized",
        "stage": "normalize",
        "stages": list(STAGES[:2]),
        "origin": _canonical(scheme, host, port),
        "method": parsed["method"],
        "request_method": parsed["request_method"],
        "requested_headers": list(parsed["requested_headers"]),
        "audit": [],
    }


def _policy(policy):
    if not isinstance(policy, dict) or set(policy) != set(POLICY_KEYS):
        _fail()
    origins = policy["allow_origins"]
    methods = policy["allow_methods"]
    headers = policy["allow_headers"]
    credentials = policy["allow_credentials"]
    max_age = policy["max_age"]
    expose = policy["expose"]
    if not isinstance(origins, list) or not origins:
        _fail()
    if not all(isinstance(rule, str) and rule for rule in origins):
        _fail()
    for rule in origins:
        if rule == "*":
            continue
        if "://" not in rule:
            _fail()
    if not isinstance(methods, list) or not all(isinstance(item, str) for item in methods):
        _fail()
    if not all(item in METHODS for item in methods):
        _fail()
    if not isinstance(headers, list) or not all(isinstance(item, str) for item in headers):
        _fail()
    for name in headers:
        if name != name.lower() or not HEADER.match(name):
            _fail()
    if not isinstance(credentials, bool):
        _fail()
    if not isinstance(max_age, int) or isinstance(max_age, bool) or not 0 <= max_age:
        _fail()
    if not isinstance(expose, list) or not all(isinstance(item, str) for item in expose):
        _fail()
    return {
        "allow_origins": list(origins),
        "allow_methods": list(methods),
        "allow_headers": list(headers),
        "allow_credentials": credentials,
        "max_age": max_age,
        "expose": list(expose),
    }


def _rule_matches(origin, rule):
    if rule == "*":
        return True
    if "://" not in rule:
        _fail()
    scheme, host = rule.split("://", 1)
    if scheme != "https" or not host:
        _fail()
    if host.startswith("*."):
        suffix = host[2:]
        if not HOST.match(suffix):
            _fail()
        target = origin.split("://", 1)[1].split(":", 1)[0]
        if not target.endswith(suffix):
            return False
        label = target[: -len(suffix)]
        return label != "" and "." not in label
    if "*" in host:
        _fail()
    return origin == "https://%s" % host.lower()


def match_rules(normalized, policy):
    """Match the canonical origin against the allowlist rules."""
    if normalized.get("stage") != "normalize":
        return normalized
    config = _policy(policy)
    if config["allow_credentials"] and len(config["allow_origins"]) == 0:
        return _rejected("match", "insecure_wildcard")
    origin = normalized["origin"]
    matched = None
    for rule in config["allow_origins"]:
        if _rule_matches(origin, rule):
            matched = rule
            break
    if matched is None:
        return _denied("match", "origin_not_allowed")
    return {
        "state": "matched",
        "stage": "match",
        "stages": list(STAGES[:3]),
        "origin": origin,
        "rule": matched,
        "wildcard": matched == "*",
        "method": normalized["method"],
        "request_method": normalized["request_method"],
        "requested_headers": list(normalized["requested_headers"]),
        "config": config,
        "audit": [],
    }


def decide(matched, parsed):
    """Decide whether the preflight or actual request may receive CORS headers."""
    if matched.get("stage") != "match" or matched.get("state") != "matched":
        return matched
    config = matched["config"]
    method = parsed["method"]
    request_method = matched["request_method"]
    requested = list(matched["requested_headers"])
    preflight = method == "OPTIONS" and request_method is not None
    if preflight:
        if request_method not in METHODS:
            return _denied("decide", "method_not_allowed")
        if config["allow_methods"] and request_method not in config["allow_methods"]:
            return _denied("decide", "method_not_allowed")
        if any(name not in config["allow_headers"] for name in requested):
            return _denied("decide", "header_not_allowed")
    return {
        "state": "decided",
        "stage": "decide",
        "stages": list(STAGES[:4]),
        "origin": matched["origin"],
        "rule": matched["rule"],
        "wildcard": matched["wildcard"],
        "config": config,
        "preflight": preflight,
        "request_method": request_method if preflight else None,
        "requested_headers": requested if preflight else [],
        "audit": [],
    }


def emit(decided):
    """Build the response headers for the decision."""
    if decided.get("state") != "decided":
        return decided
    headers = {
        "access-control-allow-origin": "*" if decided["wildcard"] else decided["origin"],
    }
    if decided["config"]["allow_credentials"]:
        headers["access-control-allow-credentials"] = "true"
    if decided["preflight"]:
        headers["access-control-allow-methods"] = decided["request_method"]
        if decided["requested_headers"]:
            headers["access-control-allow-headers"] = ", ".join(decided["requested_headers"])
        headers["access-control-max-age"] = str(decided["config"]["max_age"])
    elif decided["config"]["expose"]:
        headers["access-control-expose-headers"] = ", ".join(decided["config"]["expose"])
    state = dict(decided)
    state["state"] = "valid"
    state["stage"] = "emit"
    state["stages"] = list(STAGES)
    state["headers"] = headers
    state["audit"] = [
        {
            "origin": decided["origin"],
            "rule": decided["rule"],
            "credentials": decided["config"]["allow_credentials"],
            "preflight": decided["preflight"],
            "header_names": sorted(headers),
        }
    ]
    return state


def run_cors(bundle):
    """Drive parse, normalize, match, decide and emit with stage rollback."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("parse", "malformed_bundle")
    try:
        parsed = parse_request(bundle["request"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("parse", "malformed_request")
    try:
        normalized = normalize_origins(parsed)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("normalize", "malformed_origin")
    if normalized.get("state") in ("rejected", "denied"):
        return normalized
    try:
        matched = match_rules(normalized, bundle["policy"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("match", "malformed_policy")
    if matched.get("state") in ("rejected", "denied"):
        return matched
    try:
        decided = decide(matched, parsed)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("decide", "malformed_decision")
    if decided.get("state") in ("rejected", "denied"):
        return decided
    try:
        return emit(decided)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("emit", "malformed_response")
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
DEFAULT_HTTPS_PORT = 443
HOST = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
HEADER = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
RULE_SCHEME = "https://"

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
    """Collect the origin, method and preflight hints from the request headers.

    Header names are compared case-insensitively.  Origin occurrences are
    collected verbatim (never truncated) so the normalize stage can refuse a
    request that carries zero, one or several of them.
    """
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
        if not isinstance(name, str) or not name:
            _fail()
        key = name.lower()
        if isinstance(value, list):
            if not all(isinstance(item, str) for item in value):
                _fail()
            lowered.setdefault(key, []).extend(value)
        elif isinstance(value, str):
            lowered.setdefault(key, []).append(value)
        else:
            _fail()
    origins = lowered.get("origin", [])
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
        if values:
            for piece in values[0].split(","):
                name = piece.strip()
                if name:
                    requested.append(name)
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "method": method,
        "origins": list(origins),
        "request_method": request_method,
        "requested_headers": requested,
        "audit": [],
    }


def _split_origin(origin):
    if not isinstance(origin, str) or not origin or len(origin) > MAX_ORIGIN:
        _fail()
    if origin != origin.strip() or any(ch.isspace() for ch in origin):
        _fail()
    if "://" not in origin:
        _fail()
    scheme, rest = origin.split("://", 1)
    if not scheme or not rest:
        _fail()
    if scheme.lower() != "https":
        _fail()
    if "@" in rest or "/" in rest or "?" in rest or "#" in rest:
        _fail()
    host, sep, port = rest.partition(":")
    if not host or len(host) > 253:
        _fail()
    if not HOST.match(host.lower()):
        _fail()
    if sep:
        if not port or not port.isdigit() or not 1 <= int(port) <= 65535:
            _fail()
    return "https", host, port


def _canonical(scheme, host, port):
    canonical_host = host.lower()
    if port == "" or int(port) == DEFAULT_HTTPS_PORT:
        return "https://%s" % canonical_host
    return "https://%s:%d" % (canonical_host, int(port))


def normalize_origins(parsed):
    """Canonicalize the single origin and refuse null or malformed values."""
    if parsed.get("stage") != "parse":
        return parsed
    if "origins" not in parsed:
        return _rejected("normalize", "missing_origin")
    raw = parsed["origins"]
    if not isinstance(raw, list):
        return _rejected("normalize", "missing_origin")
    origins = []
    for value in raw:
        if not isinstance(value, str):
            return _rejected("normalize", "invalid_origin")
        origins.extend(value.split(","))
    if len(origins) == 0:
        return _rejected("normalize", "missing_origin")
    if len(origins) != 1:
        return _rejected("normalize", "multiple_origins")
    origin = origins[0]
    if not origin:
        return _rejected("normalize", "empty_origin")
    if origin.lower() == "null":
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


def _valid_rule(rule):
    """A rule is ``*``, ``https://host`` or ``https://*.host`` with one wildcard.

    A rule containing uppercase or more than one ``*`` is a malformed policy;
    it is rejected at the match stage rather than treated as a non-matching
    rule.  Rules carry no port, path, query, fragment or userinfo.
    """
    if rule == "*":
        return True
    if not rule.startswith(RULE_SCHEME):
        _fail()
    rest = rule[len(RULE_SCHEME):]
    if not rest:
        _fail()
    if any(ch in rest for ch in "/?#@"):
        _fail()
    if ":" in rest:
        _fail()
    if rest.startswith("*."):
        suffix = rest[2:]
        if not suffix or "*" in suffix or not HOST.match(suffix):
            _fail()
        return True
    if "*" in rest:
        _fail()
    if not HOST.match(rest):
        _fail()
    return True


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
        if not _valid_rule(rule):
            _fail()
    if not isinstance(methods, list) or not all(isinstance(item, str) for item in methods):
        _fail()
    if not all(item in METHODS for item in methods):
        _fail()
    if not isinstance(headers, list) or not all(isinstance(item, str) for item in headers):
        _fail()
    lowered_headers = []
    for name in headers:
        lowered = name.lower()
        if not HEADER.match(lowered):
            _fail()
        lowered_headers.append(lowered)
    if not isinstance(credentials, bool):
        _fail()
    if not isinstance(max_age, int) or isinstance(max_age, bool) or not 0 <= max_age <= MAX_AGE:
        _fail()
    if not isinstance(expose, list) or not all(isinstance(item, str) for item in expose):
        _fail()
    return {
        "allow_origins": list(origins),
        "allow_methods": list(methods),
        "allow_headers": lowered_headers,
        "allow_credentials": credentials,
        "max_age": max_age,
        "expose": list(expose),
    }


def _rule_matches(origin, rule):
    if rule == "*":
        return True
    rest = rule[len(RULE_SCHEME):]
    _, target = origin.split("://", 1)
    if rest.startswith("*."):
        suffix = rest[2:]
        # A non-default port makes the origin unsuited to a portless rule.
        if ":" in target:
            return False
        if not target.endswith("." + suffix):
            return False
        label = target[: -(len(suffix) + 1)]
        return label != "" and "." not in label
    return target == rest


def match_rules(normalized, policy):
    """Match the canonical origin against the allowlist rules."""
    if normalized.get("stage") != "normalize":
        return normalized
    try:
        config = _policy(policy)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("match", "malformed_policy")
    if config["allow_credentials"] and "*" in config["allow_origins"]:
        return _rejected("match", "insecure_wildcard")
    origin = normalized["origin"]
    matched = None
    try:
        for rule in config["allow_origins"]:
            if _rule_matches(origin, rule):
                matched = rule
                break
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("match", "malformed_policy")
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
        if not config["allow_methods"] or request_method not in config["allow_methods"]:
            return _denied("decide", "method_not_allowed")
        allowed = config["allow_headers"]
        for name in requested:
            lowered = name.lower()
            if not HEADER.match(lowered) or lowered not in allowed:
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
        "vary": "origin",
        "access-control-allow-origin": "*" if decided["wildcard"] else decided["origin"],
    }
    if decided["config"]["allow_credentials"]:
        headers["access-control-allow-credentials"] = "true"
    if decided["preflight"]:
        headers["access-control-allow-methods"] = decided["request_method"]
        if decided["requested_headers"]:
            headers["access-control-allow-headers"] = ", ".join(
                name.lower() for name in decided["requested_headers"]
            )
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

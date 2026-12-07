"""Public acceptance tests for the CORS policy exercise."""

from __future__ import annotations

import pytest

from corsguard import (
    STAGES,
    emit,
    match_rules,
    normalize_origins,
    parse_request,
    profile,
    run_cors,
)

POLICY = {
    "allow_origins": ["https://app.example.com", "https://*.example.com"],
    "allow_methods": ["GET", "POST", "PUT"],
    "allow_headers": ["content-type", "x-request-id"],
    "allow_credentials": True,
    "max_age": 600,
    "expose": ["x-total-count"],
}


def test_profile_and_request_parsing():
    front = profile()
    assert front["stages"] == ["parse", "normalize", "match", "decide", "emit"]
    assert front["methods"] == ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"]
    assert front["max_age"] == 86400 and front["vary"] == "origin"

    parsed = parse_request(
        {
            "method": "OPTIONS",
            "headers": {
                "origin": "https://app.example.com",
                "access-control-request-method": "PUT",
                "access-control-request-headers": "Content-Type, X-Request-Id",
            },
        }
    )
    assert parsed["stage"] == "parse" and parsed["stages"] == ["parse"]
    assert parsed["origins"] == ["https://app.example.com"]
    assert parsed["request_method"] == "PUT"
    assert parsed["requested_headers"] == ["Content-Type", "X-Request-Id"]

    multiple = parse_request(
        {"method": "GET", "headers": {"origin": ["https://a.example.com", "https://b.example.com"]}}
    )
    assert len(multiple["origins"]) == 2

    with pytest.raises(ValueError):
        parse_request({"method": "TRACE", "headers": {}})


def test_origin_normalisation():
    normalized = normalize_origins(
        parse_request({"method": "GET", "headers": {"origin": "HTTPS://App.Example.COM:443"}})
    )
    assert normalized["stage"] == "normalize" and normalized["stages"] == ["parse", "normalize"]
    assert normalized["origin"] == "https://app.example.com"

    for bad in (
        "null",
        "https://app.example.com/path",
        "http://app.example.com",
        "https://app.example.com:0",
        "app.example.com",
    ):
        out = normalize_origins(parse_request({"method": "GET", "headers": {"origin": bad}}))
        assert out["state"] == "rejected", bad


def test_allowlist_matching():
    policy = {"allow_origins": ["https://*.example.com"], "allow_methods": ["GET"], "allow_headers": [], "allow_credentials": False, "max_age": 60, "expose": []}
    normalized = normalize_origins(
        parse_request({"method": "GET", "headers": {"origin": "https://shop.example.com"}})
    )
    matched = match_rules(normalized, policy)
    assert matched["state"] == "matched" and matched["rule"] == "https://*.example.com"
    assert matched["wildcard"] is False and matched["origin"] == "https://shop.example.com"

    out = run_cors(
        {
            "request": {"method": "GET", "headers": {"origin": "https://shop.example.com"}},
            "policy": POLICY,
        }
    )
    assert out["state"] == "valid"
    assert out["headers"]["access-control-allow-origin"] == "https://shop.example.com"

    evil = run_cors(
        {
            "request": {"method": "GET", "headers": {"origin": "https://evil-example.com"}},
            "policy": POLICY,
        }
    )
    assert evil["state"] == "denied" and evil["reason"] == "origin_not_allowed"


def test_preflight_headers():
    out = run_cors(
        {
            "request": {
                "method": "OPTIONS",
                "headers": {
                    "origin": "https://app.example.com",
                    "access-control-request-method": "PUT",
                    "access-control-request-headers": "Content-Type, X-Request-Id",
                },
            },
            "policy": POLICY,
        }
    )
    assert out["state"] == "valid" and out["stage"] == "emit"
    assert out["stages"] == list(STAGES)
    assert out["headers"] == {
        "access-control-allow-origin": "https://app.example.com",
        "vary": "origin",
        "access-control-allow-credentials": "true",
        "access-control-allow-methods": "PUT",
        "access-control-allow-headers": "content-type, x-request-id",
        "access-control-max-age": "600",
    }


def test_pipeline_limits_and_stage_rollback():
    over = run_cors(
        {
            "request": {"method": "GET", "headers": {"origin": "https://app.example.com"}},
            "policy": dict(POLICY, max_age=86401),
        }
    )
    assert over["state"] == "rejected" and over["stage"] == "match"
    assert over["reason"] == "malformed_policy" and over["stages"] == ["parse", "normalize", "match"]
    assert over["headers"] == {} and over["audit"] == []

    empty = run_cors(
        {
            "request": {
                "method": "OPTIONS",
                "headers": {
                    "origin": "https://app.example.com",
                    "access-control-request-method": "PUT",
                },
            },
            "policy": dict(POLICY, allow_methods=[]),
        }
    )
    assert empty["state"] == "denied" and empty["reason"] == "method_not_allowed"
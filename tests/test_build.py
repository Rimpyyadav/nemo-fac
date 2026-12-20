import pytest
import yaml
from pydantic import ValidationError

from nemoclaw_factory.builders import build_policy, build_provider, write_all
from nemoclaw_factory.spec import Spec, load_spec

EXAMPLE = "examples/github-reader.toml"


def test_policy_is_read_only_and_enforced():
    p = build_policy(load_spec(EXAMPLE))
    ep = p["network_policies"]["github_api"]["endpoints"][0]
    assert ep["access"] == "read-only" and ep["enforcement"] == "enforce"


def test_provider_contains_no_secret_value():
    prov = build_provider(load_spec(EXAMPLE))
    assert prov["credentials"][0]["env_vars"] == ["GITHUB_TOKEN"]
    assert "value" not in prov["credentials"][0]


def test_outputs_written_and_parse(tmp_path):
    write_all(load_spec(EXAMPLE), tmp_path)
    for n in ("agent.yaml", "policy.yaml", "provider.yaml"):
        yaml.safe_load((tmp_path / n).read_text())
    assert "403" in (tmp_path / "smoke_test.sh").read_text()


def test_wildcard_host_rejected():
    with pytest.raises(ValidationError):
        Spec.model_validate({"meta": {"name": "x"},
                             "endpoints": [{"name": "a", "host": "*.example.com", "binaries": ["/usr/bin/curl"]}]})


def test_unknown_field_rejected():
    with pytest.raises(ValidationError):
        Spec.model_validate({"meta": {"name": "x"}, "typo": 1, "endpoints": []})


def test_provider_endpoints_are_l7_inspected():
    ep = build_provider(load_spec(EXAMPLE))["endpoints"][0]
    assert ep["protocol"] == "rest" and ep["access"] == "read-only"


def test_header_auth_requires_header_name():
    base = {"meta": {"name": "x"},
            "endpoints": [{"name": "a", "host": "api.example.com", "binaries": ["/usr/bin/curl"]}]}
    with pytest.raises(ValidationError):
        Spec.model_validate({**base, "credential": {"env_var": "TOK", "auth_style": "header"}})
    Spec.model_validate({**base, "credential": {"env_var": "TOK", "auth_style": "header", "header_name": "X-Api-Key"}})


def test_bearer_defaults_to_authorization_header():
    cred = build_provider(load_spec(EXAMPLE))["credentials"][0]
    assert cred["auth_style"] == "bearer" and cred["header_name"] == "Authorization"

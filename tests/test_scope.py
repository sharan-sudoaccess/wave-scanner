"""Scope enforcement: allowlist semantics and private-address policy."""

from __future__ import annotations

import pytest

from wavescan.core.scope import ScopeError, ScopePolicy, parse_scope_entry


def fake_resolver(table: dict[str, list[str]]):
    def resolve(host: str) -> list[str]:
        if host not in table:
            raise OSError("NXDOMAIN")
        return table[host]

    return resolve


PUBLIC = fake_resolver({
    "example.com": ["93.184.216.34"],
    "app.example.com": ["93.184.216.35"],
    "internal.example.com": ["10.0.0.7"],
    "mixed.example.com": ["93.184.216.36", "127.0.0.1"],
    "metadata.example.com": ["169.254.169.254"],
    "mapped.example.com": ["::ffff:127.0.0.1"],
})


class TestAllowlist:
    def test_exact_host_does_not_imply_subdomains(self) -> None:
        policy = ScopePolicy(["example.com"])
        assert policy.host_in_scope("example.com")
        assert policy.host_in_scope("EXAMPLE.com.")
        assert not policy.host_in_scope("app.example.com")

    def test_wildcard_matches_subdomains_not_apex(self) -> None:
        policy = ScopePolicy(["*.example.com"])
        assert policy.host_in_scope("app.example.com")
        assert policy.host_in_scope("a.b.example.com")
        assert not policy.host_in_scope("example.com")
        assert not policy.host_in_scope("evilexample.com")
        assert not policy.host_in_scope("example.com.evil.net")

    def test_cidr_matches_ip_literals_only(self) -> None:
        policy = ScopePolicy(["10.0.0.0/24"])
        assert policy.host_in_scope("10.0.0.42")
        assert not policy.host_in_scope("10.0.1.1")
        assert not policy.host_in_scope("example.com")

    @pytest.mark.parametrize("entry", ["*.com", "*", "foo.*.com", ""])
    def test_rejects_bad_or_overbroad_entries(self, entry: str) -> None:
        with pytest.raises(ValueError):
            parse_scope_entry(entry)

    def test_empty_scope_rejected(self) -> None:
        with pytest.raises(ValueError):
            ScopePolicy([])

    def test_url_entry_reduced_to_host(self) -> None:
        assert ScopePolicy(["https://example.com/path"]).host_in_scope("example.com")


class TestCheckUrl:
    def test_in_scope_public_host_passes(self) -> None:
        assert ScopePolicy(["example.com"], resolver=PUBLIC).check_url("https://example.com/x?a=1") == "example.com"

    def test_out_of_scope_host_is_never_resolved(self) -> None:
        calls: list[str] = []

        def spy(host: str) -> list[str]:
            calls.append(host)
            return ["93.184.216.34"]

        with pytest.raises(ScopeError, match="not in scope"):
            ScopePolicy(["example.com"], resolver=spy).check_url("https://other.org/")
        assert calls == []

    @pytest.mark.parametrize("url", ["ftp://example.com/", "file:///etc/passwd", "javascript:alert(1)", "http:///nohost"])
    def test_rejects_bad_scheme_or_missing_host(self, url: str) -> None:
        with pytest.raises(ScopeError):
            ScopePolicy(["example.com"], resolver=PUBLIC).check_url(url)

    @pytest.mark.parametrize(
        "host", ["internal.example.com", "mixed.example.com", "metadata.example.com", "mapped.example.com"]
    )
    def test_private_resolution_refused_by_default(self, host: str) -> None:
        with pytest.raises(ScopeError, match="non-public"):
            ScopePolicy(["*.example.com"], resolver=PUBLIC).check_url(f"http://{host}/")

    @pytest.mark.parametrize("url", ["http://127.0.0.1/", "http://[::1]/", "http://192.168.1.1/", "http://localhost/"])
    def test_private_literals_and_localhost_refused_by_default(self, url: str) -> None:
        policy = ScopePolicy(["127.0.0.1", "::1", "192.168.1.0/24", "localhost"])
        with pytest.raises(ScopeError, match="non-public"):
            policy.check_url(url)

    def test_allow_private_permits_lab_targets(self) -> None:
        policy = ScopePolicy(["127.0.0.1", "*.example.com"], allow_private=True, resolver=PUBLIC)
        assert policy.check_url("http://127.0.0.1:8080/") == "127.0.0.1"
        assert policy.check_url("http://internal.example.com/") == "internal.example.com"

    def test_allow_private_does_not_widen_allowlist(self) -> None:
        with pytest.raises(ScopeError, match="not in scope"):
            ScopePolicy(["127.0.0.1"], allow_private=True).check_url("http://10.0.0.1/")

    def test_unresolvable_host_refused(self) -> None:
        with pytest.raises(ScopeError, match="could not resolve"):
            ScopePolicy(["nx.example.com"], resolver=PUBLIC).check_url("http://nx.example.com/")

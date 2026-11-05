from subscout.core.scope import Scope


def test_in_scope_name():
    s = Scope(root_domains={"example.com"})
    assert s.in_scope_name("example.com")
    assert s.in_scope_name("api.example.com")
    assert s.in_scope_name("a.b.example.com")
    assert not s.in_scope_name("notexample.com")
    assert not s.in_scope_name("example.com.evil.com")
    assert not s.in_scope_name("evilexample.com")


def test_is_shared_infra():
    assert Scope.is_shared_infra("CLOUDFLARE, INC.")
    assert Scope.is_shared_infra("Amazon.com, Inc.")
    assert Scope.is_shared_infra("Fastly")
    assert not Scope.is_shared_infra("Some Random Hosting LLC")
    assert not Scope.is_shared_infra(None)


def test_ptr_scan_targets_is_capped_to_24():
    s = Scope(root_domains={"example.com"}, ptr_cidr_prefix=24)
    targets = s.ptr_scan_targets("93.184.216.34")
    assert len(targets) == 254
    assert "93.184.216.1" in targets
    assert "93.184.216.254" in targets
    assert "93.184.217.1" not in targets  # outside the /24


def test_ptr_scan_targets_bad_ip_returns_empty():
    s = Scope(root_domains={"example.com"})
    assert s.ptr_scan_targets("not-an-ip") == []


class TestFcrdns:
    """Forward-confirmed reverse DNS is the main anti-noise mechanism for
    deep-mode PTR sweeps -- a bare PTR hit is never enough on its own.
    """

    def test_accepts_in_scope_forward_confirmed(self):
        s = Scope(root_domains={"example.com"})
        assert s.accept_ptr_result("host.example.com", "93.184.216.34", {"93.184.216.50"})

    def test_rejects_out_of_scope_name_even_if_forward_confirmed(self):
        s = Scope(root_domains={"example.com"})
        assert not s.accept_ptr_result(
            "host.totally-unrelated.com", "93.184.216.34", {"93.184.216.50"}
        )

    def test_rejects_in_scope_name_without_forward_confirmation(self):
        s = Scope(root_domains={"example.com"})
        # the IP that the PTR name forward-resolves to is nowhere near the
        # /24 we reverse-looked-up -- classic sign of an unrelated/garbage
        # PTR record and must be dropped
        assert not s.accept_ptr_result("host.example.com", "93.184.216.34", {"8.8.8.8"})

    def test_rejects_when_forward_resolution_empty(self):
        s = Scope(root_domains={"example.com"})
        assert not s.accept_ptr_result("host.example.com", "93.184.216.34", set())

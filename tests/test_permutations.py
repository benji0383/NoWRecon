from subscout.core.permutations import generate


def test_generates_mutations_of_known_label():
    perms = generate({"api.example.com"}, "example.com")
    assert "api-dev.example.com" in perms
    assert "dev-api.example.com" in perms
    assert "devapi.example.com" in perms
    assert "apidev.example.com" in perms


def test_ignores_root_and_multi_level_names():
    perms = generate({"example.com", "a.b.example.com"}, "example.com")
    assert perms == set()


def test_ignores_out_of_scope_names():
    perms = generate({"api.other.com"}, "example.com")
    assert perms == set()


def test_respects_max_candidates_cap():
    known = {f"svc{i}.example.com" for i in range(50)}
    perms = generate(known, "example.com", max_candidates=100)
    assert len(perms) <= 100

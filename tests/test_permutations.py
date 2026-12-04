from subscout.core.permutations import generate
from subscout.core.deep_brute import generate as generate_deep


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


def test_excluded_names_do_not_consume_candidate_budget():
    known = {"api.example.com"}
    excluded = {"api-dev.example.com", "dev-api.example.com"}
    perms = generate(known, "example.com", max_candidates=1, exclude=excluded)
    assert len(perms) == 1
    assert not (perms & excluded)


def test_deep_mutations_are_deterministic_and_honor_exclusions():
    known = {"api-dev.example.com", "web-prod.example.com", "app-dev.example.com"}
    excluded = {"api-dev.example.com", "web-prod.example.com", "app-dev.example.com"}
    first = generate_deep(known, "example.com", max_candidates=50, exclude=excluded)
    second = generate_deep(known, "example.com", max_candidates=50, exclude=excluded)
    assert first == second
    assert not (first & excluded)

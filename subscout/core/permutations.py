"""dnsgen-style permutation generation.

Takes hostnames already confirmed to exist and mutates their leftmost label
with common affixes/numbers/separators, producing candidates like
`api2.example.com`, `dev-api.example.com`, `api-old.example.com` from a
known `api.example.com`. This is what finds siblings that no passive
source ever indexed.
"""

from __future__ import annotations

from subscout.core.models import normalize_name

AFFIXES = [
    "dev", "test", "staging", "stage", "stg", "qa", "uat", "preprod", "prod",
    "demo", "sandbox", "beta", "alpha", "new", "old", "legacy", "backup",
    "internal", "external", "public", "private", "v1", "v2", "v3",
    "1", "2", "3", "01", "02", "temp", "tmp", "canary", "preview",
]

SEPARATORS = ["-", "", "."]


def _leftmost_label(name: str, root: str) -> str | None:
    if name == root:
        return None
    suffix = "." + root
    if not name.endswith(suffix):
        return None
    prefix = name[: -len(suffix)]
    if "." in prefix:
        return None  # only mutate single-level names for now, keeps the set sane
    return prefix


def generate(
    known_names: set[str],
    root_domain: str,
    max_candidates: int = 20000,
    exclude: set[str] | None = None,
) -> set[str]:
    root_domain = normalize_name(root_domain)
    candidates: set[str] = set()
    excluded = {normalize_name(name) for name in (exclude or set())}
    labels = set()
    for name in known_names:
        label = _leftmost_label(normalize_name(name), root_domain)
        if label:
            labels.add(label)

    for label in sorted(labels):
        for affix in AFFIXES:
            for sep in SEPARATORS:
                for candidate in (
                    f"{label}{sep}{affix}.{root_domain}",
                    f"{affix}{sep}{label}.{root_domain}",
                ):
                    if candidate in excluded or candidate in candidates:
                        continue
                    candidates.add(candidate)
                    if len(candidates) >= max_candidates:
                        return candidates
    return candidates

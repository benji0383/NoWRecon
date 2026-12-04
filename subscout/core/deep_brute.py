"""Deep brute: pattern-aware mutation beyond the plain affix-swap in
permutations.py.

Two ingredients, both kept target-specific where possible so this doesn't
turn into "generate every combination of every word", which is exactly the
kind of noise the project has avoided from the start:

1. Structural pattern mining -- every ALREADY-CONFIRMED name for this
   target is tokenized (on '-', '_', '.', and letter/digit boundaries)
   into a sequence of literal separators and WORD/NUM slots. A shape that
   recurs across more than one confirmed name (e.g. several names
   following WORD-WORD, meaning this org tends to write <service>-<env>)
   is treated as "this organization's own naming convention" and reused:
   other words already seen at this target, plus a short curated list of
   real-world dev/staging/CI words, get substituted into the SAME slots
   with the SAME literal separators the org already uses.

2. A curated (not randomly generated) list of real-world dev/staging/CI
   naming words and a small set of plausible numeric suffixes, used both
   as substitution material for mined shapes and, far more conservatively,
   as a generic fallback when a target has too few confirmed names to
   mine a repeated shape from at all.

Unlike permutations.py's `generate`, this mutates MULTI-level labels too
(`de.app` is tokenized across the dot, not skipped), and a mined shape can
insert more than one token at once (`api-dev-01`), which a single
affix-swap can't produce.

This is explicitly a second, heavier, opt-in round on top of the normal
permutation round -- slower, still probabilistic, meant to run only when
asked for (--deep-brute), not as part of every deep-mode scan.
"""

from __future__ import annotations

import re
from collections import Counter
from itertools import product

from subscout.core.models import normalize_name

_TOKEN_RE = re.compile(r"[a-z]+|[0-9]+|[.\-_]")
_PUNCT = {".", "-", "_"}

# Real-world dev/staging/CI/feature-branch vocabulary -- curated, not
# generated, specifically so substitutions stay plausible instead of
# becoming an unbounded dictionary attack.
CURATED_WORDS = [
    "dev", "test", "staging", "stage", "stg", "qa", "uat", "preprod", "prod",
    "sandbox", "demo", "canary", "preview", "beta", "alpha", "int", "ci",
    "cd", "build", "release", "rc", "hotfix", "feature", "feat", "pr",
    "branch", "nightly", "internal", "external", "legacy", "old", "new",
    "backup", "temp", "tmp",
]

# Deliberately short -- real ticket/build numbers are unguessable, this is
# just the handful of numeric shapes that show up constantly in practice
# (version-ish, zero-padded sequence-ish, a couple of recent years).
CURATED_NUMBERS = ["1", "2", "3", "01", "02", "03", "001", "v1", "v2", "v3"]

# Per-slot cap on substitution candidates (vocabulary words + curated words
# combined, ranked) -- the real lever that keeps generation bounded even
# for a shape with many slots or a target with a huge found-name list.
_MAX_SUBS_PER_SLOT = 12
_MAX_CANDIDATES_PER_SHAPE = 400


def tokenize(prefix: str) -> list[str]:
    """Splits a hostname's prefix (everything before the root domain) into
    an alternating list of word/digit runs and single punctuation
    characters, e.g. 'api-dev2.app' -> ['api','-','dev','2','.','app'].
    """
    return _TOKEN_RE.findall(prefix.lower())


def _shape_of(tokens: list[str]) -> tuple[str, ...]:
    """The structural "shape" of a tokenized prefix: punctuation stays
    literal, word/digit tokens become WORD/NUM placeholders. Two names
    with the same shape share the same naming convention even if the
    actual words differ.
    """
    shape = []
    for tok in tokens:
        if tok in _PUNCT:
            shape.append(tok)
        elif tok.isdigit():
            shape.append("NUM")
        else:
            shape.append("WORD")
    return tuple(shape)


def _leftmost_prefix(name: str, root: str) -> str | None:
    suffix = "." + root
    if name == root or not name.endswith(suffix):
        return None
    return name[: -len(suffix)]


def _has_adjacent_duplicate(slot_positions: list[int], combo: tuple[str, ...]) -> bool:
    """True if two WORD/NUM slots next to each other in the slot list ended
    up with the same substituted value -- 'api-api' or 'dev-dev' carries no
    information a single 'api'/'dev' didn't already have, so it's filtered
    rather than counted against the candidate budget.
    """
    for (pos_a, val_a), (pos_b, val_b) in zip(
        zip(slot_positions, combo), zip(slot_positions[1:], combo[1:])
    ):
        if pos_b - pos_a == 2 and val_a == val_b:  # exactly one punctuation token between them
            return True
    return False


def _rank_words(vocabulary: Counter) -> list[str]:
    """Target's own words first (most-seen first), then curated words not
    already covered -- so a mined shape's substitutions lean on what this
    specific organization actually calls things before falling back to
    generic dev/staging vocabulary.
    """
    own = [w for w, _ in vocabulary.most_common()]
    extra = [w for w in CURATED_WORDS if w not in vocabulary]
    return (own + extra)[:_MAX_SUBS_PER_SLOT]


def generate(
    known_names: set[str],
    root_domain: str,
    min_shape_occurrences: int = 2,
    max_candidates: int = 6000,
    exclude: set[str] | None = None,
) -> set[str]:
    root_domain = normalize_name(root_domain)
    excluded = {normalize_name(name) for name in (exclude or set())}

    prefixes: list[str] = []
    for name in sorted(known_names):
        prefix = _leftmost_prefix(normalize_name(name), root_domain)
        if prefix:
            prefixes.append(prefix)
    if not prefixes:
        return set()

    tokenized = [tokenize(p) for p in prefixes]
    shapes = Counter(_shape_of(t) for t in tokenized)

    vocabulary: Counter = Counter()
    for tokens in tokenized:
        for tok in tokens:
            if tok not in _PUNCT and not tok.isdigit():
                vocabulary[tok] += 1
    word_subs = _rank_words(vocabulary)
    num_subs = CURATED_NUMBERS

    candidates: set[str] = set()

    def add_candidate(prefix: str) -> bool:
        candidate = f"{prefix}.{root_domain}"
        if candidate in excluded or candidate in candidates:
            return False
        candidates.add(candidate)
        return True

    # 1. Mined shapes: patterns this organization's own names actually
    # follow more than once -- highest-confidence source, tried first so
    # the global cap is spent on these before the generic fallback.
    mined_shapes = [shape for shape, count in shapes.items() if count >= min_shape_occurrences]
    for shape in mined_shapes:
        slot_positions = [i for i, s in enumerate(shape) if s in ("WORD", "NUM")]
        if not slot_positions:
            continue
        per_slot_options = [
            word_subs if shape[i] == "WORD" else num_subs for i in slot_positions
        ]
        produced = 0
        examined = 0
        for combo in product(*per_slot_options):
            examined += 1
            if _has_adjacent_duplicate(slot_positions, combo):
                continue
            tokens = list(shape)
            for pos, value in zip(slot_positions, combo):
                tokens[pos] = value
            prefix = "".join(tokens)
            produced += int(add_candidate(prefix))
            if produced >= _MAX_CANDIDATES_PER_SHAPE or len(candidates) >= max_candidates:
                break
            # If a shape mostly recreates names we already know, do not
            # enumerate an enormous Cartesian product just to fill no useful
            # DNS budget.
            if examined >= _MAX_CANDIDATES_PER_SHAPE * 4:
                break
        if len(candidates) >= max_candidates:
            return candidates

    # 2. Generic fallback -- a small, fixed set of universal two-slot
    # shapes (WORD-WORD, WORD.WORD, WORD-WORD-NUM), tried only when the
    # mined patterns above didn't already eat the whole budget, and capped
    # much harder since there's no target-specific evidence behind it.
    fallback_shapes: list[tuple[str, ...]] = [
        ("WORD", "-", "WORD"),
        ("WORD", ".", "WORD"),
        ("WORD", "-", "WORD", "-", "NUM"),
    ]
    own_labels = [w for w, _ in vocabulary.most_common(_MAX_SUBS_PER_SLOT)]
    if own_labels:
        for shape in fallback_shapes:
            slot_positions = [i for i, s in enumerate(shape) if s in ("WORD", "NUM")]
            per_slot_options = [
                own_labels if shape[i] == "WORD" else num_subs for i in slot_positions
            ]
            produced = 0
            examined = 0
            for combo in product(*per_slot_options):
                examined += 1
                if _has_adjacent_duplicate(slot_positions, combo):
                    continue
                tokens = list(shape)
                for pos, value in zip(slot_positions, combo):
                    tokens[pos] = value
                prefix = "".join(tokens)
                produced += int(add_candidate(prefix))
                if produced >= _MAX_CANDIDATES_PER_SHAPE // 2 or len(candidates) >= max_candidates:
                    break
                if examined >= _MAX_CANDIDATES_PER_SHAPE * 2:
                    break
            if len(candidates) >= max_candidates:
                return candidates

    return candidates

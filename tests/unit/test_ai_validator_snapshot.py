"""Le validateur décide comme avant l'ajout des sous-causes (corpus figé).

Le résultat attendu de chaque sortie est figé dans ``tests/fixtures/ai/validator_snapshot.tsv``,
produit par le code d'avant. Ce test relit la fixture, il ne la régénère jamais.
"""

from collections import Counter

from tests.unit.validator_corpus import GENERATED, SNAPSHOT, snapshot


def test_the_validator_decisions_match_the_frozen_snapshot() -> None:
    expected = SNAPSHOT.read_text("utf-8").splitlines()

    actual = snapshot()

    assert len(actual) == len(expected)
    differences = [
        (now, before) for now, before in zip(actual, expected, strict=True) if now != before
    ]
    assert not differences, differences[:5]


def test_the_snapshot_covers_the_attacks_the_cases_and_the_generated_outputs() -> None:
    lines = [line.split("\t") for line in SNAPSHOT.read_text("utf-8").splitlines()]
    kinds = Counter(name.split(":")[0] for name, _ in lines)
    decisions = Counter(decision for _, decision in lines)

    assert kinds["gen"] == GENERATED
    assert kinds["attack"] == 101
    assert kinds["case"] == 27  # 29 cas, dont 2 refusés avant tout appel
    assert len({name for name, _ in lines}) == len(lines)
    assert decisions["accepted"] > 50
    assert decisions["bad_fields"] > 100  # sans quoi le corpus ne dit rien sur la sous-cause
    assert {"not_json", "duplicate_key", "not_object", "bad_text"} <= set(decisions)

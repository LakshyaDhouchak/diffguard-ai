"""Guards detection quality: the labelled benchmark must not regress."""

import pytest
from benchmarks.run import evaluate, total

pytestmark = pytest.mark.integration

# Documented, accepted false positives (name-based heuristics cannot tell a rename from a removal).
ACCEPTED_FALSE_POSITIVES = {"test-neg-rename-test: DG-TEST-002 fired unexpectedly"}


@pytest.fixture(scope="module")
def outcome():
    return evaluate()


def test_no_unexpected_false_negatives(outcome):
    assert outcome.false_negatives == []


def test_false_positives_are_only_the_accepted_ones(outcome):
    assert set(outcome.false_positives) <= ACCEPTED_FALSE_POSITIVES


def test_known_limitations_stay_documented(outcome):
    # If a limitation gets fixed, move the case out of `known_miss` so the corpus stays honest.
    assert outcome.unexpected_detections == []


def test_aggregate_thresholds(outcome):
    t = total(outcome)
    assert t.precision >= 0.97, t
    assert t.recall_excluding_known >= 0.99, t
    assert t.recall >= 0.88, t  # includes documented limitations

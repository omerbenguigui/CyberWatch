from collections import Counter

from scripts.replay_lab import replay


def test_review_outcomes():
    rows, _ = replay()
    assert Counter(r["verdict"] for r in rows) == {"TP": 4, "FP": 2, "TN": 3, "FN": 1}
    assert sum(bool(e["alerts"]) for e in rows[0]["events"]) == 1

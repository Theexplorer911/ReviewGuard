"""Unit tests for deterministic finding fingerprint computation."""

from __future__ import annotations

from reviewguard.findings.fingerprint import compute_finding_id
from reviewguard.findings.models import EvidenceNature, FindingStatus, TechnicalEvidence


def _make_evidence(obs_id: str, locator: str, path: str = "path/file") -> TechnicalEvidence:
    return TechnicalEvidence(
        observation_id=obs_id,
        locator=locator,
        source_path=path,
        kind="test_kind",
        value=True,
        extractor="test_extractor",
        extractor_version="1.0.0",
        nature=EvidenceNature.OBSERVED_FACT,
    )


class TestFingerprint:
    def test_fingerprint_is_deterministic(self):
        ev = (_make_evidence("obs-1", "loc-1"), _make_evidence("obs-2", "loc-2"))
        limits = ("gap_1", "gap_2")

        id1 = compute_finding_id("RULE-001", FindingStatus.CONFIRMED, ev, limits)
        id2 = compute_finding_id("RULE-001", FindingStatus.CONFIRMED, ev, limits)

        assert id1 == id2
        assert len(id1) == 64  # valid sha256 hex string

    def test_fingerprint_is_order_invariant(self):
        e1 = _make_evidence("obs-1", "loc-1")
        e2 = _make_evidence("obs-2", "loc-2")

        id_forward = compute_finding_id(
            "RULE-001", FindingStatus.CONFIRMED, (e1, e2), ("gap_a", "gap_b")
        )
        id_reverse = compute_finding_id(
            "RULE-001", FindingStatus.CONFIRMED, (e2, e1), ("gap_b", "gap_a")
        )

        assert id_forward == id_reverse

    def test_fingerprint_changes_on_rule_id(self):
        ev = (_make_evidence("obs-1", "loc-1"),)
        id1 = compute_finding_id("RULE-001", FindingStatus.CONFIRMED, ev, ())
        id2 = compute_finding_id("RULE-002", FindingStatus.CONFIRMED, ev, ())
        assert id1 != id2

    def test_fingerprint_changes_on_status(self):
        ev = (_make_evidence("obs-1", "loc-1"),)
        id1 = compute_finding_id("RULE-001", FindingStatus.CONFIRMED, ev, ())
        id2 = compute_finding_id("RULE-001", FindingStatus.POTENTIAL, ev, ())
        assert id1 != id2

    def test_fingerprint_changes_on_evidence(self):
        e1 = _make_evidence("obs-1", "loc-1")
        e2 = _make_evidence("obs-2", "loc-2")
        id1 = compute_finding_id("RULE-001", FindingStatus.CONFIRMED, (e1,), ())
        id2 = compute_finding_id("RULE-001", FindingStatus.CONFIRMED, (e2,), ())
        assert id1 != id2

    def test_fingerprint_changes_on_limitations(self):
        ev = (_make_evidence("obs-1", "loc-1"),)
        id1 = compute_finding_id("RULE-001", FindingStatus.CONFIRMED, ev, ("gap_1",))
        id2 = compute_finding_id("RULE-001", FindingStatus.CONFIRMED, ev, ("gap_2",))
        assert id1 != id2

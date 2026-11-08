"""Unit tests for public Play Store listing capture parser."""

from __future__ import annotations

import pytest
from reviewguard.evidence.errors import IdentityMismatchError
from reviewguard.integrations.google_play.data_safety.listing_capture import (
    PlayStoreListingCapture,
    SectionVisibility,
)


SAMPLE_LISTING_PRESENT = """<!DOCTYPE html>
<html>
<head><title>Test App</title></head>
<body>
<h1>About this app</h1>
<p>Package: com.example.app</p>
<div class="section-data-safety">
    <h2>Data safety</h2>
    <p>Safety starts with understanding how developers collect and share your data.</p>
</div>
</body>
</html>
"""

SAMPLE_LISTING_ABSENT = """<!DOCTYPE html>
<html>
<head><title>Test App</title></head>
<body>
<h1>About this app</h1>
<p>Package: com.example.app</p>
<p>Developer contact</p>
</body>
</html>
"""

SAMPLE_LISTING_TRUNCATED = """<!DOCTYPE html>
<html>
<head><title>Test App</title></head>
<body>
<h1>About this app</h1>
<p>Package: com.example.app</p>
"""


def test_listing_classification_present():
    capture = PlayStoreListingCapture()
    res = capture.classify_html(SAMPLE_LISTING_PRESENT, expected_package="com.example.app")
    assert res.visibility == SectionVisibility.PRESENT
    assert res.verified_listing is True


def test_listing_classification_absent():
    capture = PlayStoreListingCapture()
    res = capture.classify_html(SAMPLE_LISTING_ABSENT, expected_package="com.example.app")
    assert res.visibility == SectionVisibility.NOT_DISPLAYED
    assert res.verified_listing is True


def test_listing_classification_truncated():
    capture = PlayStoreListingCapture()
    res = capture.classify_html(SAMPLE_LISTING_TRUNCATED, expected_package="com.example.app")
    assert res.visibility == SectionVisibility.UNKNOWN
    assert res.verified_listing is False


def test_listing_package_mismatch_raises():
    capture = PlayStoreListingCapture()
    with pytest.raises(IdentityMismatchError):
        capture.classify_html(SAMPLE_LISTING_PRESENT, expected_package="com.other.app")

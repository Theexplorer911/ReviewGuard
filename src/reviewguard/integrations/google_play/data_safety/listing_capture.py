"""Public Google Play Store listing capture parser and classifier."""

from __future__ import annotations

from enum import Enum
from reviewguard.domain.models import DomainModel
from reviewguard.evidence.errors import IdentityMismatchError


class SectionVisibility(str, Enum):
    PRESENT = "PRESENT"
    NOT_DISPLAYED = "NOT_DISPLAYED"
    UNKNOWN = "UNKNOWN"


class ListingClassification(DomainModel):
    visibility: SectionVisibility
    package_name: str
    verified_listing: bool
    details: str


class PlayStoreListingCapture:
    """Parses captured HTML snapshots of Google Play Store app listings."""

    def classify_html(self, html_content: str, expected_package: str) -> ListingClassification:
        # 1. Package verification check in HTML
        if expected_package not in html_content:
            raise IdentityMismatchError(
                f"Store listing page does not contain expected package '{expected_package}'"
            )

        # 2. Check for parser failure / truncated page indicators
        if "<html" not in html_content or "</html>" not in html_content:
            return ListingClassification(
                visibility=SectionVisibility.UNKNOWN,
                package_name=expected_package,
                verified_listing=False,
                details="Truncated or malformed HTML page snapshot",
            )

        # 3. Check for Data safety section indicators
        # Google Play listings render data safety in section headers / URL anchors
        has_data_safety_header = (
            "Data safety" in html_content or
            "data-safety" in html_content or
            "See details</a>" in html_content and "Safety" in html_content
        )

        has_complete_listing_page = "About this app" in html_content or "Developer contact" in html_content

        if has_data_safety_header:
            return ListingClassification(
                visibility=SectionVisibility.PRESENT,
                package_name=expected_package,
                verified_listing=True,
                details="Data safety section clearly visible on verified store listing",
            )

        if has_complete_listing_page:
            # Complete listing page loaded, but Data safety header is absent
            return ListingClassification(
                visibility=SectionVisibility.NOT_DISPLAYED,
                package_name=expected_package,
                verified_listing=True,
                details="Verified complete store listing conclusively lacks Data safety section",
            )

        return ListingClassification(
            visibility=SectionVisibility.UNKNOWN,
            package_name=expected_package,
            verified_listing=False,
            details="Inconclusive page structure; cannot verify section presence",
        )

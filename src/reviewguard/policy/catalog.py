"""Authoritative policy catalog domain models.

Defines the base catalog entry and specialized polymorphic entries for
API reason codes, permissions, target SDK schedules, and platform guidelines.
"""

from __future__ import annotations

from typing import Annotated, Literal, Union

from pydantic import Field, field_validator

from reviewguard.domain.models import DomainModel


# ── Shared Base Entry ──────────────────────────────────────────────────────────

class BaseCatalogEntry(DomainModel):
    """Common metadata shared across all authoritative catalog entries."""

    entry_id: str
    title: str
    authority: Literal["Apple", "Google"]
    document: str
    section: str
    url: str
    summary: str


# ── Specialized Polymorphic Entries ───────────────────────────────────────────

class ReasonCodeItem(DomainModel):
    """A specific approved reason code under a Required Reason API category."""

    code: str
    description: str
    documentation_url: str | None = None


class ApiReasonCatalogEntry(BaseCatalogEntry):
    """Catalog entry for Apple Required Reason API categories."""

    catalog_type: Literal["api_reason"] = "api_reason"
    category_key: str                     # e.g., "NSPrivacyAccessedAPICategoryUserDefaults"
    allowed_reasons: tuple[ReasonCodeItem, ...]

    @field_validator("allowed_reasons")
    @classmethod
    def _non_empty_reasons(cls, v: tuple[ReasonCodeItem, ...]) -> tuple[ReasonCodeItem, ...]:
        if len(v) == 0:
            raise ValueError("allowed_reasons must contain at least one reason item.")
        return v


class PermissionCatalogEntry(BaseCatalogEntry):
    """Catalog entry for Android permissions."""

    catalog_type: Literal["permission"] = "permission"
    permission_name: str                  # e.g., "android.permission.CAMERA"
    protection_level: Literal["dangerous", "normal", "signature", "internal"]
    permission_group: str | None = None
    dangerous: bool = True
    declaration_required: bool = True


class TargetSdkCatalogEntry(BaseCatalogEntry):
    """Catalog entry for Google Play Target API level deadlines."""

    catalog_type: Literal["target_sdk"] = "target_sdk"
    min_target_sdk: int
    enforcement_date: str                 # ISO-8601 date, e.g. "2024-08-31"
    app_type: Literal["new_apps", "updates", "all"]


class GuidelineCatalogEntry(BaseCatalogEntry):
    """Catalog entry for general App Store or Play Store review guidelines."""

    catalog_type: Literal["guideline"] = "guideline"
    severity_guidance: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] | None = None
    scope: str                            # e.g., "privacy", "security", "store_listing"


# Discriminated union for polymorphic catalog entries
CatalogEntry = Annotated[
    Union[
        ApiReasonCatalogEntry,
        PermissionCatalogEntry,
        TargetSdkCatalogEntry,
        GuidelineCatalogEntry,
    ],
    Field(discriminator="catalog_type"),
]


# ── Catalog Container ─────────────────────────────────────────────────────────

class Catalog(DomainModel):
    """A collection of catalog entries sharing a common domain and version."""

    catalog_id: str                       # e.g. "ios_required_reasons"
    catalog_version: str                  # e.g. "1.0.0"
    authority: Literal["Apple", "Google"]
    description: str
    entries: tuple[CatalogEntry, ...]

    def get_entry(self, entry_id: str) -> CatalogEntry | None:
        """Find an entry by its unique entry_id."""
        for entry in self.entries:
            if entry.entry_id == entry_id:
                return entry
        return None

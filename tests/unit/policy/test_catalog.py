"""Unit tests for reviewguard.policy.catalog — authoritative reference catalogs."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from reviewguard.policy.catalog import (
    ApiReasonCatalogEntry,
    BaseCatalogEntry,
    Catalog,
    GuidelineCatalogEntry,
    PermissionCatalogEntry,
    ReasonCodeItem,
    TargetSdkCatalogEntry,
)


class TestCatalogModels:
    def test_base_catalog_entry_creation(self):
        entry = BaseCatalogEntry(
            entry_id="TEST_BASE",
            title="Base Citation",
            authority="Apple",
            document="Doc Title",
            section="1.0",
            url="https://developer.apple.com",
            summary="A base summary",
        )
        assert entry.entry_id == "TEST_BASE"
        assert entry.authority == "Apple"

    def test_api_reason_catalog_entry(self):
        entry = ApiReasonCatalogEntry(
            entry_id="TEST_USER_DEFAULTS",
            title="User Defaults API",
            authority="Apple",
            document="Required Reason API",
            section="User Defaults",
            url="https://developer.apple.com/reasons",
            summary="UserDefaults access",
            category_key="NSPrivacyAccessedAPICategoryUserDefaults",
            allowed_reasons=(
                ReasonCodeItem(code="CA92.1", description="Access from same app"),
            ),
        )
        assert entry.catalog_type == "api_reason"
        assert len(entry.allowed_reasons) == 1
        assert entry.allowed_reasons[0].code == "CA92.1"

    def test_api_reason_empty_reasons_rejected(self):
        with pytest.raises(ValidationError):
            ApiReasonCatalogEntry(
                entry_id="TEST_BAD",
                title="Bad API",
                authority="Apple",
                document="Doc",
                section="1.0",
                url="https://example.com",
                summary="summary",
                category_key="NSPrivacyAccessedAPICategoryUserDefaults",
                allowed_reasons=(),  # non-empty validation must fail
            )

    def test_permission_catalog_entry(self):
        entry = PermissionCatalogEntry(
            entry_id="android.permission.CAMERA",
            title="Camera Permission",
            authority="Google",
            document="Play Policy",
            section="Permissions",
            url="https://support.google.com/permissions",
            summary="Access camera device",
            permission_name="android.permission.CAMERA",
            protection_level="dangerous",
            permission_group="CAMERA",
            dangerous=True,
            declaration_required=True,
        )
        assert entry.catalog_type == "permission"
        assert entry.dangerous is True
        assert entry.protection_level == "dangerous"

    def test_target_sdk_catalog_entry(self):
        entry = TargetSdkCatalogEntry(
            entry_id="TARGET_SDK_2024",
            title="Target SDK 34",
            authority="Google",
            document="Play Policy",
            section="Target SDK",
            url="https://support.google.com/target-sdk",
            summary="Target API 34 required",
            min_target_sdk=34,
            enforcement_date="2024-08-31",
            app_type="all",
        )
        assert entry.catalog_type == "target_sdk"
        assert entry.min_target_sdk == 34

    def test_guideline_catalog_entry(self):
        entry = GuidelineCatalogEntry(
            entry_id="GUIDELINE_5_1_2",
            title="Privacy Manifests",
            authority="Apple",
            document="App Store Review Guidelines",
            section="5.1.2",
            url="https://developer.apple.com/guidelines",
            summary="Privacy manifest rules",
            severity_guidance="HIGH",
            scope="privacy",
        )
        assert entry.catalog_type == "guideline"
        assert entry.severity_guidance == "HIGH"


class TestCatalogContainer:
    def test_catalog_get_entry(self):
        entry1 = GuidelineCatalogEntry(
            entry_id="GUIDELINE_1",
            title="Guideline 1",
            authority="Apple",
            document="Doc",
            section="1.0",
            url="https://example.com",
            summary="Summary 1",
            scope="privacy",
        )
        entry2 = ApiReasonCatalogEntry(
            entry_id="REASON_1",
            title="Reason 1",
            authority="Apple",
            document="Doc",
            section="2.0",
            url="https://example.com",
            summary="Summary 2",
            category_key="NSPrivacyAccessedAPICategoryUserDefaults",
            allowed_reasons=(ReasonCodeItem(code="CA92.1", description="desc"),),
        )

        catalog = Catalog(
            catalog_id="test_catalog",
            catalog_version="1.0.0",
            authority="Apple",
            description="Test catalog description",
            entries=(entry1, entry2),
        )

        assert catalog.get_entry("GUIDELINE_1") is entry1
        assert catalog.get_entry("REASON_1") is entry2
        assert catalog.get_entry("NON_EXISTENT") is None

    def test_catalog_polymorphic_deserialization(self):
        raw_catalog = {
            "catalog_id": "test_poly",
            "catalog_version": "1.0.0",
            "authority": "Apple",
            "description": "Polymorphic test",
            "entries": [
                {
                    "catalog_type": "guideline",
                    "entry_id": "G1",
                    "title": "G1 Title",
                    "authority": "Apple",
                    "document": "Doc",
                    "section": "1.0",
                    "url": "https://example.com",
                    "summary": "Summary",
                    "scope": "privacy",
                },
                {
                    "catalog_type": "api_reason",
                    "entry_id": "R1",
                    "title": "R1 Title",
                    "authority": "Apple",
                    "document": "Doc",
                    "section": "2.0",
                    "url": "https://example.com",
                    "summary": "Summary",
                    "category_key": "CatKey",
                    "allowed_reasons": [{"code": "ABC.1", "description": "Desc"}],
                },
            ],
        }

        catalog = Catalog(**raw_catalog)
        assert len(catalog.entries) == 2
        assert isinstance(catalog.entries[0], GuidelineCatalogEntry)
        assert isinstance(catalog.entries[1], ApiReasonCatalogEntry)

    def test_catalog_invalid_type_rejected(self):
        raw_catalog = {
            "catalog_id": "test_invalid",
            "catalog_version": "1.0.0",
            "authority": "Apple",
            "description": "Invalid test",
            "entries": [
                {
                    "catalog_type": "unknown_type",
                    "entry_id": "X1",
                    "title": "Title",
                    "authority": "Apple",
                    "document": "Doc",
                    "section": "1.0",
                    "url": "https://example.com",
                    "summary": "Summary",
                }
            ],
        }
        with pytest.raises(ValidationError):
            Catalog(**raw_catalog)

"""Scoped archive views for iOS and Android."""

from reviewguard.scanning.views.base import ArchiveView
from reviewguard.scanning.views.ipa import AppBundleView
from reviewguard.scanning.views.apk import ApkView

__all__ = ["ArchiveView", "AppBundleView", "ApkView"]

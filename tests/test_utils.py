"""Tests for package utilities."""

import pytest

from pkggate.utils import TarballRef, parse_metadata_path, parse_tarball_path


class TestTarballParsing:
    """Test tarball path parsing."""

    def test_parse_simple_tarball(self) -> None:
        """Parse simple tarball paths."""
        ref = parse_tarball_path("lodash/-/lodash-4.17.21.tgz")
        assert ref == TarballRef(name="lodash", version="4.17.21")

    def test_parse_scoped_tarball(self) -> None:
        """Parse scoped package tarballs."""
        ref = parse_tarball_path("@babel/core/-/core-7.24.0.tgz")
        assert ref == TarballRef(name="@babel/core", version="7.24.0")

    def test_parse_numeric_prerelease_as_complete_version(self) -> None:
        ref = parse_tarball_path("pkg/-/pkg-1.0.0-1.tgz")
        assert ref == TarballRef(name="pkg", version="1.0.0-1")

    def test_parse_scoped_numeric_prerelease_as_complete_version(self) -> None:
        ref = parse_tarball_path("@scope/pkg/-/pkg-1.0.0-1.tgz")
        assert ref == TarballRef(name="@scope/pkg", version="1.0.0-1")

    def test_parse_build_metadata(self) -> None:
        ref = parse_tarball_path("pkg/-/pkg-1.0.0+build.5.tgz")
        assert ref == TarballRef(name="pkg", version="1.0.0+build.5")

    @pytest.mark.parametrize(
        "path",
        [
            "pkg/-/other-1.0.0.tgz",
            "pkg/-/pkg-1.0.tgz",
            "pkg/-/pkg-1.0.0-01.tgz",
            "pkg/-/pkg-1.0.0-.tgz",
            "evil%2Dpkg/-/evil%2Dpkg-1.0.0.tgz",
            "pkg/-/pkg-1.0.0%2D1.tgz",
        ],
    )
    def test_rejects_noncanonical_tarball_identity(self, path: str) -> None:
        assert parse_tarball_path(path) is None

    def test_invalid_tarball_path(self) -> None:
        """Invalid paths should return None."""
        assert parse_tarball_path("invalid") is None
        assert parse_tarball_path("lodash/missing") is None


class TestMetadataParsing:
    """Test metadata path parsing."""

    def test_parse_simple_name(self) -> None:
        """Parse simple package names."""
        name = parse_metadata_path("lodash")
        assert name == "lodash"

    def test_parse_scoped_name(self) -> None:
        """Parse scoped package names."""
        name = parse_metadata_path("@babel/core")
        assert name == "@babel/core"

    def test_parse_legacy_mixed_case_name_without_normalizing_identity(self) -> None:
        assert parse_metadata_path("Legacy_Pkg.name") == "Legacy_Pkg.name"

    @pytest.mark.parametrize(
        "path",
        [
            "evil%2Dpkg",
            "pkg%2Fextra",
            "pkg?extra",
            "pkg#extra",
            ".pkg",
            "_pkg",
            "@scope/pkg/extra",
            "//pkg",
        ],
    )
    def test_rejects_noncanonical_metadata_identity(self, path: str) -> None:
        assert parse_metadata_path(path) is None

    def test_invalid_metadata_path(self) -> None:
        """Invalid paths should return None."""
        assert parse_metadata_path("@invalid") is None
        assert parse_metadata_path("") is None

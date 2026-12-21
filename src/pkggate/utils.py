"""Path and name helpers for npm registry requests."""

from __future__ import annotations

import re
from typing import NamedTuple

# npm names are URL path components. Keep legacy mixed-case names, but reject
# leading dots/underscores, delimiters, percent encodings, and overlong names.
_COMPONENT = r"(?![._])[A-Za-z0-9._~!*'()-]+"
_NAME = rf"(?:@{_COMPONENT}/{_COMPONENT}|{_COMPONENT})"

# Tarball request:
#   <pkg>/-/<pkg>-<version>.tgz
#   @<scope>/<pkg>/-/<pkg>-<version>.tgz
# The filename is anchored to the package basename below; a greedy generic
# filename prefix would truncate numeric prereleases such as 1.0.0-1 to 1.
_TARBALL = re.compile(rf"^(?P<name>{_NAME})/-/(?P<filename>[^/]+)\.tgz$")

# Metadata document request:
#   <pkg>
#   @<scope>/<pkg>
_METADATA = re.compile(rf"^(?P<name>{_NAME})$")

_SEMVER = re.compile(
    r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-(?P<prerelease>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)


class TarballRef(NamedTuple):
    name: str
    version: str


def _valid_name(name: str) -> bool:
    return len(name) <= 214


def _valid_semver(version: str) -> bool:
    match = _SEMVER.fullmatch(version)
    if match is None:
        return False
    prerelease = match.group("prerelease")
    if prerelease is None:
        return True
    return not any(
        identifier.isdigit() and len(identifier) > 1 and identifier.startswith("0")
        for identifier in prerelease.split(".")
    )


def parse_tarball_path(path: str) -> TarballRef | None:
    path = path.removeprefix("/")
    match = _TARBALL.fullmatch(path)
    if not match:
        return None
    name = match.group("name")
    if not _valid_name(name):
        return None
    basename = name.rsplit("/", 1)[-1]
    prefix = f"{basename}-"
    filename = match.group("filename")
    if not filename.startswith(prefix):
        return None
    version = filename[len(prefix) :]
    if not _valid_semver(version):
        return None
    return TarballRef(name=name, version=version)


def parse_metadata_path(path: str) -> str | None:
    path = path.removeprefix("/")
    path = path.removesuffix("/")
    match = _METADATA.fullmatch(path)
    if not match:
        return None
    name = match.group("name")
    return name if _valid_name(name) else None


def is_tarball_url(url_path: str) -> bool:
    return parse_tarball_path(url_path) is not None

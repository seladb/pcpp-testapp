"""
Smoke tests for an extracted PcapPlusPlus release package.

Usage: python3 -m pytest ci/release_test --package <package-dir> --tag <release-tag>
"""

from pathlib import Path

import pytest


def pytest_addoption(parser):
    parser.addoption(
        "--package",
        type=lambda path: Path(path).resolve(),
        required=True,
        help="Extracted PcapPlusPlus package directory",
    )
    parser.addoption("--tag", required=True, help="Expected release tag, e.g. v26.07")


@pytest.fixture
def package(request) -> Path:
    return request.config.getoption("--package")


@pytest.fixture
def tag(request) -> str:
    return request.config.getoption("--tag")

"""
Smoke tests for an extracted PcapPlusPlus release package.

Usage: python3 -m pytest ci/release_test --package <package-dir> --tag <release-tag>
"""

import shutil
import subprocess
import sys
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


@pytest.fixture(scope="session")
def package(request) -> Path:
    return request.config.getoption("--package")


@pytest.fixture(scope="session")
def tag(request) -> str:
    return request.config.getoption("--tag")


@pytest.fixture(scope="session")
def run():
    """Run a command, assert it succeeded and return its output"""

    def run(*command, cwd, env=None):
        result = subprocess.run(
            command,
            cwd=cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=600,
        )
        # pytest shows this output only when the test fails, e.g. the compiler CMake found
        print(f"$ {' '.join(map(str, command))}\n{result.stdout}")
        assert result.returncode == 0, result.stdout
        return result.stdout

    return run


@pytest.fixture(scope="session")
def cmake_build(package, run):
    """Build an app with CMake against the package and return the app's executable"""

    def build(source_dir, name):
        # Build the app the way users do: in a "build" folder inside the app's folder.
        # Remove the folder first, so a previous run's CMake cache isn't reused.
        shutil.rmtree(source_dir / "build", ignore_errors=True)
        run(
            "cmake",
            "-S",
            ".",
            "-B",
            "build",
            f"-DPcapPlusPlus_ROOT={package}",
            cwd=source_dir,
        )
        # Visual Studio builds Debug by default, which doesn't link with a Release
        # package. Other generators ignore --config. --verbose shows the full compile
        # and link commands.
        run(
            "cmake",
            "--build",
            "build",
            "--config",
            "Release",
            "--verbose",
            cwd=source_dir,
        )

        # The apps' CMakeLists.txt put the binary next to the sources, or in a Release
        # folder with Visual Studio
        if sys.platform == "win32":
            name += ".exe"
        executable = source_dir / name
        if not executable.is_file():
            executable = source_dir / "Release" / name
        return executable

    return build

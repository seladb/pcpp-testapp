import subprocess
import sys

import pytest

# BenchmarkExample and BenchmarkExampleGoogle are not here because they don't have a "-v" flag
EXAMPLES = [
    "ArpSpoofing",
    "Arping",
    "DNSResolver",
    "DnsSpoofing",
    "HttpAnalyzer",
    "IPDefragUtil",
    "IPFragUtil",
    "IcmpFileTransfer-catcher",
    "IcmpFileTransfer-pitcher",
    "PcapPrinter",
    "PcapSearch",
    "PcapSplitter",
    "SSLAnalyzer",
    "TLSFingerprinting",
    "TcpReassembly",
    "X509Toolkit",
]


@pytest.mark.parametrize("example", EXAMPLES)
def test_example_version(package, tag, example):
    executable = f"{example}.exe" if sys.platform == "win32" else example
    result = subprocess.run(
        [package / "bin" / executable, "-v"], capture_output=True, text=True, timeout=30
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"{example} {tag} (official release)" in result.stdout.splitlines()

import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

PCAP_DIR = Path(__file__).resolve().parents[2] / "pcap"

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


@pytest.fixture
def run_example(package, tmp_path):
    """
    Returns a function that runs an example in a temporary directory, checks that it
    succeeded and returns its output
    """

    def run(example, *args):
        executable = f"{example}.exe" if sys.platform == "win32" else example
        result = subprocess.run(
            [package / "bin" / executable, *args],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        return result.stdout

    return run


def stat(output, name):
    """Return the number in a summary line such as "Total packets read:   66" """
    match = re.search(rf"^\s*{re.escape(name)}:\s+(\d+)", output, re.MULTILINE)
    assert match, f"'{name}' not found in the output:\n{output}"
    return int(match.group(1))


@pytest.mark.parametrize("example", EXAMPLES)
def test_example_version(run_example, tag, example):
    output = run_example(example, "-v")
    assert f"{example} {tag} (official release)" in output.splitlines()


def test_pcap_printer(run_example):
    output = run_example("PcapPrinter", PCAP_DIR / "many-protocols.pcap")
    assert "Finished. Printed 4709 packets" in output

    # Each layer is printed in a separate line, e.g. "TCP Layer, [SYN], Src port: 64370, Dst port: 80"
    layers = Counter(line.split(",")[0] for line in output.splitlines())
    assert layers["Ethernet II Layer"] == 4707
    assert layers["VLAN Layer"] == 44
    assert layers["ARP Layer"] == 4
    assert layers["IPv4 Layer"] == 4683
    assert layers["IPv6 Layer"] == 16
    assert layers["ICMP Layer"] == 109
    assert layers["TCP Layer"] == 4321
    assert layers["UDP Layer"] == 269
    assert layers["DHCPv6 Layer"] == 2
    assert layers["DNS query"] == 128
    assert layers["DNS query response"] == 124
    assert layers["HTTP request"] == 153
    assert layers["HTTP response"] == 162
    assert layers["TLS 1.0 Layer"] == 20
    assert layers["TLS 1.2 Layer"] == 578


def test_pcap_search(run_example):
    output = run_example("PcapSearch", "-d", PCAP_DIR, "-s", "tcp port 80", "-n")
    assert "Searched 4 files in 1 directories, 3318 packets were matched" in output


def test_pcap_splitter(run_example, tmp_path):
    output = run_example(
        "PcapSplitter",
        "-f",
        PCAP_DIR / "many-protocols.pcap",
        "-o",
        tmp_path,
        "-m",
        "packet-count",
        "-p",
        "1000",
    )
    assert "Read and written 4709 packets to 5 files" in output
    assert sorted(path.name for path in tmp_path.iterdir()) == [
        "many-protocols-0000.pcap",
        "many-protocols-0001.pcap",
        "many-protocols-0002.pcap",
        "many-protocols-0003.pcap",
        "many-protocols-0004.pcap",
    ]


def test_ip_defrag_util(run_example, tmp_path):
    output = run_example(
        "IPDefragUtil", PCAP_DIR / "ip-frag.pcap", "-o", tmp_path / "defrag.pcap"
    )
    assert stat(output, "Total packets read") == 3000
    assert stat(output, "IPv4 packets reassembled") == 190

    # Check the reassembled packets in the output file
    output = run_example("PcapPrinter", tmp_path / "defrag.pcap")
    assert "Finished. Printed 190 packets" in output
    ipv4_lines = [line for line in output.splitlines() if line.startswith("IPv4 Layer")]
    assert len(ipv4_lines) == 190
    # Fragments are printed as e.g. "IPv4 Layer, First fragment [offset= 0], Src: ..."
    fragments = [line for line in ipv4_lines if "fragment" in line.lower()]
    assert not fragments, f"{len(fragments)} packets are still fragments"
    assert output.count("\nUDP Layer") == 190
    # The input packets are at most 1514 bytes, the maximum size of an Ethernet packet
    lengths = [
        int(n) for n in re.findall(r"^Packet length: (\d+)", output, re.MULTILINE)
    ]
    assert min(lengths) > 1514


def test_ip_frag_util(run_example, tmp_path):
    # Fragment the packets, then reassemble them with IPDefragUtil
    output = run_example(
        "IPFragUtil",
        PCAP_DIR / "tcp-reassembly.pcap",
        "-s",
        "96",
        "-o",
        tmp_path / "frag.pcap",
    )
    assert stat(output, "IPv4 packets fragmented") == 43
    assert stat(output, "Total packets written to output file") == 465

    output = run_example("IPDefragUtil", tmp_path / "frag.pcap", "-o", "defrag.pcap")
    assert stat(output, "IPv4 packets reassembled") == 43


def test_tcp_reassembly(run_example, tmp_path):
    output = run_example(
        "TcpReassembly", "-r", PCAP_DIR / "tcp-reassembly.pcap", "-o", tmp_path
    )
    assert "Done! processed 1 connections" in output
    connection = tmp_path / "172.16.133.54.64370-23.21.118.18.80.txt"
    content = connection.read_text(encoding="utf-8", errors="replace")
    assert content.startswith("GET /s1.js?d=469 HTTP/1.1")
    assert "HTTP/1.1 200 OK" in content


def test_http_analyzer(run_example):
    output = run_example("HttpAnalyzer", "-f", PCAP_DIR / "many-protocols.pcap")
    assert stat(output, "Number of HTTP packets") == 3252
    assert stat(output, "Number of HTTP requests") == 153
    assert stat(output, "Number of HTTP responses") == 162


def test_ssl_analyzer(run_example):
    output = run_example("SSLAnalyzer", "-f", PCAP_DIR / "many-protocols.pcap")
    assert stat(output, "Number of SSL packets") == 401
    assert stat(output, "Number of SSL flows") == 20
    assert stat(output, "Number of SSL flows with successful handshake") == 18


def test_tls_fingerprinting(run_example, tmp_path):
    output = run_example(
        "TLSFingerprinting",
        "-r",
        PCAP_DIR / "many-protocols.pcap",
        "-o",
        tmp_path / "tls.csv",
    )
    assert stat(output, "TLS ClientHello packets") == 20
    assert stat(output, "Unique ClientHello TLS fingerprints") == 2
    # A header line and a line for each ClientHello
    assert len((tmp_path / "tls.csv").read_text().splitlines()) == 21


def test_x509_toolkit(run_example, tmp_path):
    output = run_example(
        "X509Toolkit",
        "pcap-extract",
        "-i",
        PCAP_DIR / "many-protocols.pcap",
        "-o",
        tmp_path,
        "-f",
        "PEM",
        "-s",
    )
    assert stat(output, "Certificates parsed") == 28
    assert len(list(tmp_path.glob("*.pem"))) == 28

    output = run_example("X509Toolkit", "info", "-i", tmp_path / "1.pem")
    assert "CN=www.google.com" in output

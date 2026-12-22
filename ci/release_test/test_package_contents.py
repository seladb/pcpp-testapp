import calendar
import re
import sys

import pytest

IS_WINDOWS = sys.platform == "win32"
IS_MACOS = sys.platform == "darwin"

# Headers that are in every package
HEADERS = [
    "ArpLayer.h",
    "Asn1Codec.h",
    "AssertionUtils.h",
    "BgpLayer.h",
    "CiscoHdlcLayer.h",
    "CotpLayer.h",
    "CryptoDataReader.h",
    "CryptoKeyDecoder.h",
    "DeprecationUtils.h",
    "Device.h",
    "DeviceListBase.h",
    "DhcpLayer.h",
    "DhcpV6Layer.h",
    "DnsLayer.h",
    "DnsLayerEnums.h",
    "DnsResource.h",
    "DnsResourceData.h",
    "DoIpLayer.h",
    "EthDot3Layer.h",
    "EthLayer.h",
    "FtpLayer.h",
    "GeneralUtils.h",
    "GreLayer.h",
    "GtpLayer.h",
    "HttpLayer.h",
    "IPLayer.h",
    "IPReassembly.h",
    "IPSecLayer.h",
    "IPv4Layer.h",
    "IPv6Extensions.h",
    "IPv6Layer.h",
    "IcmpLayer.h",
    "IcmpV6Layer.h",
    "IgmpLayer.h",
    "IpAddress.h",
    "IpAddressUtils.h",
    "IpUtils.h",
    "LLCLayer.h",
    "LRUList.h",
    "Layer.h",
    "LdapLayer.h",
    "Logger.h",
    "MacAddress.h",
    "ModbusLayer.h",
    "MplsLayer.h",
    "MySqlLayer.h",
    "NdpLayer.h",
    "NetworkUtils.h",
    "NflogLayer.h",
    "NtpLayer.h",
    "NullLoopbackLayer.h",
    "OUILookup.h",
    "ObjectPool.h",
    "PPPoELayer.h",
    "Packet.h",
    "PacketTrailerLayer.h",
    "PacketUtils.h",
    "PayloadLayer.h",
    "PcapDevice.h",
    "PcapFileDevice.h",
    "PcapFilter.h",
    "PcapLiveDevice.h",
    "PcapLiveDeviceList.h",
    "PcapPlusPlusVersion.h",
    "PemCodec.h",
    "PointerVector.h",
    "PostgresLayer.h",
    "ProtocolType.h",
    "RadiusLayer.h",
    "RawPacket.h",
    "RawSocketDevice.h",
    "S7CommLayer.h",
    "SSHLayer.h",
    "SSLCommon.h",
    "SSLHandshake.h",
    "SSLLayer.h",
    "SdpLayer.h",
    "SingleCommandTextProtocol.h",
    "SipLayer.h",
    "Sll2Layer.h",
    "SllLayer.h",
    "SmtpLayer.h",
    "SomeIpLayer.h",
    "SomeIpSdLayer.h",
    "StpLayer.h",
    "SystemUtils.h",
    "TLVData.h",
    "TablePrinter.h",
    "TcpLayer.h",
    "TcpReassembly.h",
    "TelnetLayer.h",
    "TextBasedProtocol.h",
    "TimespecTimeval.h",
    "TpktLayer.h",
    "UdpLayer.h",
    "VlanLayer.h",
    "VrrpLayer.h",
    "VxlanLayer.h",
    "WakeOnLanLayer.h",
    "WireGuardLayer.h",
    "X509Decoder.h",
    "X509ExtensionDataDecoder.h",
]

if IS_WINDOWS:
    HEADERS += ["PcapRemoteDevice.h", "PcapRemoteDeviceList.h", "WinPcapLiveDevice.h"]
elif not IS_MACOS:
    # PcapPlusPlus' CMake treats FreeBSD as Linux, so it gets this header too
    HEADERS += ["LinuxNicInformationSocket.h"]

EXAMPLES = [
    "ArpSpoofing",
    "Arping",
    "BenchmarkExample",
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

# Not built with MinGW or when cross-compiling, e.g. the macOS x86_64 package that is
# built on an arm64 machine
OPTIONAL_EXAMPLES = ["BenchmarkExampleGoogle"]

LIBRARIES = ["Common++", "Packet++", "Pcap++"]


def names(directory):
    return sorted(path.name for path in directory.iterdir())


def check_files(directory, expected, optional=()):
    """Check that the directory has all the expected files, and no other files"""
    actual = set(names(directory))
    missing = sorted(set(expected) - actual)
    unexpected = sorted(actual - set(expected) - set(optional))
    assert (missing, unexpected) == ([], []), (
        f"In {directory.name}: missing {missing}, unexpected {unexpected}"
    )


@pytest.fixture
def lib_dir(package):
    """Some Linux distributions (Fedora, RHEL) use lib64 instead of lib"""
    lib_dirs = [
        package / name for name in ("lib", "lib64") if (package / name).is_dir()
    ]
    assert len(lib_dirs) == 1, f"Expected either lib or lib64, found {lib_dirs}"
    return lib_dirs[0]


@pytest.fixture
def version(tag):
    return tag.removeprefix("v")


def test_top_level(package, lib_dir):
    assert names(package) == sorted(
        ["LICENSE", "README.release.md", "bin", "example-app", "include", lib_dir.name]
    )


@pytest.fixture
def readme(package):
    return (package / "README.release.md").read_text(encoding="utf-8")


def test_readme_title(readme, tag):
    # Tags are vYY.MM, e.g. v26.07 is the July 2026 release
    year, month = tag.removeprefix("v").split(".")
    title = (
        f"{calendar.month_name[int(month)]} 20{year} release of PcapPlusPlus ({tag})"
    )
    assert readme.splitlines()[0] == title


def test_readme_package_contents(request, readme, package, lib_dir, tag):
    # Known bugs in the v26.07 READMEs. Fixed READMEs in later releases should pass.
    if tag == "v26.07":
        if lib_dir.name == "lib64":
            reason = (
                "The v26.07 README says lib/, but Fedora and RHEL packages have lib64/"
            )
            request.applymarker(pytest.mark.xfail(reason=reason, strict=True))
        elif IS_WINDOWS and (lib_dir / "libCommon++.a").is_file():
            reason = "The v26.07 MinGW README lists Visual Studio's .lib library names"
            request.applymarker(pytest.mark.xfail(reason=reason, strict=True))

    section = re.search(r"This package contains:\n-+\n(.*?)\n\n", readme, re.DOTALL)
    assert section, "No 'This package contains' section"

    # Every folder the README mentions, e.g. "(under `lib/cmake/pcapplusplus`)", exists
    folders = re.findall(r"\(under `([^`]+)`\)", section.group(1))
    assert folders
    missing = [f for f in folders if not (package / f.replace("\\", "/")).is_dir()]
    assert missing == [], f"Folders in the README that aren't in the package: {missing}"

    # The README lists the library files, e.g. "    - libCommon++.a"
    listed = sorted(re.findall(r"^ {4}- (\S+)$", section.group(1), re.MULTILINE))
    actual = sorted(path.name for path in lib_dir.iterdir() if path.is_file())
    assert listed == actual


def test_headers(package):
    assert names(package / "include") == ["pcapplusplus"]
    check_files(package / "include" / "pcapplusplus", HEADERS)


def test_examples(package):
    extension = ".exe" if IS_WINDOWS else ""
    check_files(
        package / "bin",
        [example + extension for example in EXAMPLES],
        optional=[example + extension for example in OPTIONAL_EXAMPLES],
    )


def test_libraries(lib_dir):
    actual = sorted(path.name for path in lib_dir.iterdir() if path.is_file())
    unix_names = sorted(f"lib{library}.a" for library in LIBRARIES)
    if IS_WINDOWS:
        # Visual Studio packages have .lib files, MinGW packages have the Unix names
        visual_studio_names = sorted(f"{library}.lib" for library in LIBRARIES)
        assert actual in (visual_studio_names, unix_names)
    else:
        assert actual == unix_names


def test_cmake_files(lib_dir, version):
    cmake_dir = lib_dir / "cmake" / "pcapplusplus"
    actual = names(cmake_dir)
    expected = [
        "FindPCAP.cmake",
        "PcapPlusPlusConfig.cmake",
        "PcapPlusPlusConfigVersion.cmake",
        "PcapPlusPlusTargets.cmake",
    ]
    if IS_WINDOWS:
        expected.append("FindPacket.cmake")
    # Visual Studio debug packages have PcapPlusPlusTargets-debug.cmake instead
    targets = [
        name for name in actual if re.fullmatch(r"PcapPlusPlusTargets-\w+\.cmake", name)
    ]
    assert len(targets) == 1, (
        f"Expected one PcapPlusPlusTargets-<config>.cmake, found {targets}"
    )
    assert actual == sorted(expected + targets)

    config_version = (cmake_dir / "PcapPlusPlusConfigVersion.cmake").read_text()
    assert f'set(PACKAGE_VERSION "{version}")' in config_version


@pytest.mark.skipif(IS_WINDOWS, reason="Windows packages don't have a pkg-config file")
def test_pkg_config(lib_dir, version):
    assert names(lib_dir / "pkgconfig") == ["PcapPlusPlus.pc"]
    pc_file = (lib_dir / "pkgconfig" / "PcapPlusPlus.pc").read_text()
    assert f"Version: {version}" in pc_file.splitlines()
    assert "-lPcap++ -lPacket++ -lCommon++" in pc_file

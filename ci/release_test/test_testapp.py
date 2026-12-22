import os
import re
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

# The root of this repo, with pcpp-testapp's sources
REPO_DIR = Path(__file__).resolve().parents[2]

# An address reserved for documentation (TEST-NET-1). Packets to it leave through the
# default interface, and nothing needs to answer them.
TEST_NET_IP = "192.0.2.1"
TEST_NET_PORT = 9
PACKET_COUNT = 5


@pytest.fixture(scope="module")
def testapp(cmake_build):
    # Build once for all the tests in this file
    return cmake_build(REPO_DIR, "PcapPlusPlusTestApp")


def test_testapp_version(testapp, tag, run):
    output = run(testapp, "-v", cwd=REPO_DIR)
    assert f"PcapPlusPlusTestApp {tag} (official release)" in output.splitlines()


def capture_command(testapp, *args):
    command = [str(testapp), *args]
    # Capturing on Linux needs root. Use sudo where it doesn't ask for a password, like on
    # the CI runners. On macOS, sudo doesn't pass on SIGINT to the app, so the user must
    # be allowed to capture, e.g. in the access_bpf group, or as the CI workflow sets up.
    if (
        sys.platform.startswith("linux")
        and os.geteuid() != 0
        and subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0
    ):
        # sudo drops LD_LIBRARY_PATH, which the Intel compiler's runtime may need
        env = [f"LD_LIBRARY_PATH={os.environ.get('LD_LIBRARY_PATH', '')}"]
        command = ["sudo", "-n", "env", *env, *command]
    return command


def stop(process):
    # The app captures until Ctrl+C. On Windows, Ctrl+Break can be sent to a process group.
    if sys.platform == "win32":
        process.send_signal(signal.CTRL_BREAK_EVENT)
    else:
        process.send_signal(signal.SIGINT)


def test_live_capture(testapp, tmp_path):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        # Connecting a UDP socket sends nothing, it only picks the default interface's IP
        sock.connect((TEST_NET_IP, TEST_NET_PORT))
        local_ip, _ = sock.getsockname()

        process = subprocess.Popen(
            capture_command(testapp, "-i", local_ip, "-o", "capture.pcap"),
            cwd=tmp_path,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            # Its own process group, so stop() reaches it. sudo doesn't pass on a signal
            # from its own process group, assuming the app got it too.
            start_new_session=sys.platform != "win32",
            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
        )
        try:
            # The app's output is buffered until it exits, so wait for it to start capturing
            time.sleep(3)
            for i in range(PACKET_COUNT):
                sock.send(f"pcpp-testapp packet {i}".encode())
            time.sleep(1)
            stop(process)
            output, _ = process.communicate(timeout=30)
        finally:
            if process.poll() is None:
                # If the app runs through sudo, this kills only sudo, and the app may keep
                # the output open. Wait only a little, so the test fails instead of hanging.
                process.kill()
                process.communicate(timeout=10)

    print(output)
    assert process.returncode == 0, output
    # Check that packets were captured, not which ones: on some platforms the capture
    # doesn't include the packets this test sends, but other traffic
    assert "Packet length:" in output
    total = re.search(r"Total packet count: (\d+)", output)
    assert total and int(total.group(1)) > 0, output
    # A pcap file header is 24 bytes, so a larger file has packets
    assert (tmp_path / "capture.pcap").stat().st_size > 24


def test_testapp_makefile(request, package, tag, run):
    lib_dir = package / "lib64" if (package / "lib64").is_dir() else package / "lib"
    # Build in place, like the CMake build. Remove its binary first, to see that make
    # built a new one.
    binary = REPO_DIR / (
        "PcapPlusPlusTestApp.exe" if sys.platform == "win32" else "PcapPlusPlusTestApp"
    )
    binary.unlink(missing_ok=True)

    if sys.platform == "win32" and (lib_dir / "Common++.lib").is_file():
        pytest.skip("Makefiles don't apply to Visual Studio packages")
    if tag == "v26.07" and lib_dir.name == "lib64":
        reason = "The v26.07 PcapPlusPlus.pc has libdir=${prefix}/lib, not lib64"
        request.applymarker(pytest.mark.xfail(reason=reason, strict=True))

    # make reads environment variables as Makefile variables
    env = dict(os.environ)
    if sys.platform == "win32":
        # Like the MinGW README says: point the Makefile to the package and the SDK. The
        # CI workflow sets PCAP_ROOT to the Npcap SDK.
        env["PCAPPLUSPLUS_ROOT"] = package.as_posix()
    else:
        # Like the README says: set prefix in PcapPlusPlus.pc to the package path, and
        # point pkg-config to it
        pkgconfig_dir = lib_dir / "pkgconfig"
        pc_file = pkgconfig_dir / "PcapPlusPlus.pc"
        pc_file.write_text(
            re.sub(
                r"^prefix=.*$", f'prefix="{package}"', pc_file.read_text(), flags=re.M
            )
        )
        env["PKG_CONFIG_PATH"] = str(pkgconfig_dir)

    if sys.platform == "win32":
        make, makefile = "mingw32-make", "Makefile.windows"
    elif sys.platform.startswith("freebsd"):
        make, makefile = "make", "Makefile.freebsd"
    elif os.environ.get("CXX") == "icpx":
        # The Intel compiler package's libraries can only be linked with the Intel
        # compiler. The CI job sets CXX=icpx.
        make, makefile = "make", "Makefile.intel"
    else:
        make, makefile = "make", "Makefile.non_windows"
    run(make, "-f", makefile, cwd=REPO_DIR, env=env)
    assert binary.is_file()

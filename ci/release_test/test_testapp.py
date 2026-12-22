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

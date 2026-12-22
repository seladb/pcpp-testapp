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
    # Capturing usually needs root on Linux and macOS. Use sudo where it doesn't ask for a
    # password, like on the CI runners. Otherwise, e.g. locally, the user may already be
    # allowed to capture (like macOS's access_bpf group).
    if (
        sys.platform != "win32"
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
        local_ip, local_port = sock.getsockname()

        process = subprocess.Popen(
            capture_command(testapp, "-i", local_ip, "-o", "capture.pcap"),
            cwd=tmp_path,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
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
                process.kill()
                process.communicate()

    print(output)
    assert process.returncode == 0, output
    udp_line = f"UDP Layer, Src port: {local_port}, Dst port: {TEST_NET_PORT}"
    assert output.splitlines().count(udp_line) == PACKET_COUNT
    ipv4_line = f"IPv4 Layer, Src: {local_ip}, Dst: {TEST_NET_IP}"
    assert (
        sum(line.startswith(ipv4_line) for line in output.splitlines()) >= PACKET_COUNT
    )
    total = int(re.search(r"Total packet count: (\d+)", output).group(1))
    assert total >= PACKET_COUNT
    # A pcap file header is 24 bytes, so a larger file has packets
    assert (tmp_path / "capture.pcap").stat().st_size > 24

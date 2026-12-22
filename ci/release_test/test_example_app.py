import shutil
import subprocess
import sys

import pytest


def run(*command, cwd):
    result = subprocess.run(
        command,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=600,
    )
    assert result.returncode == 0, result.stdout
    return result.stdout


@pytest.mark.skipif(
    sys.platform == "win32", reason="Building on Windows is not supported yet"
)
def test_example_app(package):
    # Build the app the way users do: in a "build" folder inside the app's folder.
    # Remove the folder first, so a previous run's CMake cache isn't reused.
    app_dir = package / "example-app"
    shutil.rmtree(app_dir / "build", ignore_errors=True)
    run(
        "cmake", "-S", ".", "-B", "build", f"-DPcapPlusPlus_ROOT={package}", cwd=app_dir
    )
    run("cmake", "--build", "build", cwd=app_dir)

    # The app's CMakeLists.txt puts the binary next to the sources, and the app reads
    # 1_packet.pcap from the current directory
    output = run(app_dir / "example-app", cwd=app_dir)
    assert output.strip() == "Source IP is '10.0.0.138'; Dest IP is '10.0.0.1'"

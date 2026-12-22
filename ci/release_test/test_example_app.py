import shutil
import subprocess
import sys


def run(*command, cwd):
    result = subprocess.run(
        command,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=600,
    )
    # pytest shows this output only when the test fails, e.g. the compiler CMake found
    print(f"$ {' '.join(map(str, command))}\n{result.stdout}")
    assert result.returncode == 0, result.stdout
    return result.stdout


def test_example_app(package):
    # Build the app the way users do: in a "build" folder inside the app's folder.
    # Remove the folder first, so a previous run's CMake cache isn't reused.
    app_dir = package / "example-app"
    shutil.rmtree(app_dir / "build", ignore_errors=True)
    run(
        "cmake", "-S", ".", "-B", "build", f"-DPcapPlusPlus_ROOT={package}", cwd=app_dir
    )
    # Visual Studio builds Debug by default, which doesn't link with a Release package.
    # Other generators ignore --config. --verbose shows the full compile and link commands.
    run("cmake", "--build", "build", "--config", "Release", "--verbose", cwd=app_dir)

    # The app's CMakeLists.txt puts the binary next to the sources, or in a Release
    # folder with Visual Studio. The app reads 1_packet.pcap from the current directory.
    name = "example-app.exe" if sys.platform == "win32" else "example-app"
    executable = app_dir / name
    if not executable.is_file():
        executable = app_dir / "Release" / name
    output = run(executable, cwd=app_dir)
    assert output.strip() == "Source IP is '10.0.0.138'; Dest IP is '10.0.0.1'"

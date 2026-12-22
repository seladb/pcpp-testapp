def test_example_app(package, cmake_build, run):
    app_dir = package / "example-app"
    executable = cmake_build(app_dir, "example-app")
    # The app reads 1_packet.pcap from the current directory
    output = run(executable, cwd=app_dir)
    assert output.strip() == "Source IP is '10.0.0.138'; Dest IP is '10.0.0.1'"

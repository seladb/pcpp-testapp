def test_readme_mentions_version(package, tag):
    readme = next(package.glob("README.release*"), None)
    assert readme is not None, "README.release is missing"
    assert tag in readme.read_text(encoding="utf-8")

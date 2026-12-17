def test_readme_exists():
    with open("README.md") as f:
        content = f.read()
    assert len(content) > 0

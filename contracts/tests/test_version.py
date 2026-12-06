import contracts


def test_version_is_semver() -> None:
    assert len(contracts.__version__.split(".")) == 3

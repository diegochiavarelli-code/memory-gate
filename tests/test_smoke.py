import memory_gate


def test_version_is_non_empty_string():
    assert isinstance(memory_gate.__version__, str)
    assert memory_gate.__version__

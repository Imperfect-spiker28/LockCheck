import importlib


def test_init_has_version() -> None:
    if 'lockcheck':
        mod = importlib.import_module('lockcheck')
        assert hasattr(mod, '__version__')

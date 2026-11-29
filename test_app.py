import unittest


class Smoke(unittest.TestCase):
    def test_import(self):
        import app  # noqa: F401

"""Version order of each ecosystem, written from the stage-2 spec text.
Run: python -m unittest discover -s tests -t . (from stage-2/, with app/ on PYTHONPATH)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
from ecosystems import parse  # noqa: E402


class Order(unittest.TestCase):
    def assertOrdered(self, ecosystem, *texts):
        keys = [parse(ecosystem, t) for t in texts]
        self.assertNotIn(None, keys, texts)
        for older, newer in zip(keys, keys[1:]):
            self.assertLess(older, newer)

    def test_plain(self):
        self.assertOrdered("plain", "0.0.1", "1.9.0", "1.10.0", "2.0.0")

    def test_wren(self):
        self.assertOrdered("wren", "1.0.0-alpha", "1.0.0-alpha.beta", "1.0.0-alpha.1",
                           "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0",
                           "1.0.1")
        self.assertEqual(parse("wren", "1.4.0+exp.7"), parse("wren", "1.4.0"))
        self.assertLess(parse("wren", "1.0.0-alpha"), parse("wren", "1.0.0-1"))  # numeric is newer

    def test_heron(self):
        self.assertOrdered("heron", "1.0.dev0", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1",
                           "1.0.1", "1!0.1")
        self.assertEqual(parse("heron", "2.0"), parse("heron", "2.0.0"))
        self.assertEqual(parse("heron", "2.0"), parse("heron", "0!2.0.0"))

    def test_crane(self):
        self.assertOrdered("crane", "1.0~rc1-1", "1.0-1", "1.0-2", "1.0.1-1", "1.0+dfsg-1",
                           "1:0.1-1")
        self.assertEqual(parse("crane", "1.0-1"), parse("crane", "0:1.0-1"))
        self.assertEqual(parse("crane", "1.0"), parse("crane", "1.0-0"))
        self.assertEqual(parse("crane", "1.02"), parse("crane", "1.2"))


class Syntax(unittest.TestCase):
    def test_rejected(self):
        for ecosystem, text in (("plain", "1.0"), ("plain", "01.0.0"), ("plain", "1.0.0-rc"),
                                ("wren", "1.0.0-"), ("wren", "1.0.0-01"), ("wren", "1.0"),
                                ("heron", "1.0.0.0.0.0"), ("heron", "1.0-1"), ("heron", "2.0rc"),
                                ("crane", "a1"), ("crane", "1.0-1-1"), ("crane", "1.0000000000"),
                                ("plain", "1.0.0" + "0" * 70)):
            self.assertIsNone(parse(ecosystem, text), (ecosystem, text))


if __name__ == "__main__":
    unittest.main()

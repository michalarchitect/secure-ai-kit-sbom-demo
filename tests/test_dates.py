import unittest

from app.dates import to_iso


class ToIsoTest(unittest.TestCase):
    def test_parses_plain_date(self):
        self.assertEqual(to_iso("1 December 2026"), "2026-12-01")


if __name__ == "__main__":
    unittest.main()

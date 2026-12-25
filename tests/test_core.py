import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import subhunter as s
import subhunter_pro as p


class Core(unittest.TestCase):
    def test_clean_keeps_scope(self):
        self.assertEqual(s.clean("*.API.Example.com.", "example.com"), "api.example.com")
        self.assertIsNone(s.clean("evilexample.com", "example.com"))

    def test_exclude(self):
        self.assertTrue(s.excluded("a.int.example.com", ["*.int.example.com"]))

    def test_permutations(self):
        out = p.permutations({"api1.example.com"}, "example.com", 500)
        self.assertIn("api2.example.com", out)
        self.assertIn("api1-dev.example.com", out)


if __name__ == "__main__":
    unittest.main()

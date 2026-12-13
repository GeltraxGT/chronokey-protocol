import pathlib
import unittest


class Scaffold(unittest.TestCase):
    def test_contract(self):
        self.assertTrue(pathlib.Path("CONTRACT.md").exists())


if __name__ == "__main__":
    unittest.main()

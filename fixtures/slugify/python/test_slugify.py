import unittest

from slugify import slugify


class SlugifyTest(unittest.TestCase):
    CASES = [
        ("", ""),
        ("Hello, World!", "hello-world"),
        ("  Hello   World  ", "hello-world"),
        ("---", ""),
        ("Café déjà vu", "caf-dj-vu"),
        ("İstanbul", "stanbul"),
        ("emoji 😀 test", "emoji-test"),
        ("中文", ""),
        ("a--b", "a-b"),
        ("ABC123", "abc123"),
        ("foo_bar", "foo-bar"),
        ("already-slug", "already-slug"),
        ("a\nb\tc", "a-b-c"),
        ("aé😀b", "ab"),
        ("ß", ""),
        ("A" * 1024, "a" * 1024),
    ]

    def test_cases(self) -> None:
        for value, expected in self.CASES:
            with self.subTest(value=value[:32]):
                self.assertEqual(slugify(value), expected)

    def test_rejects_non_string(self) -> None:
        with self.assertRaises(TypeError):
            slugify(42)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()

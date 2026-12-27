"""Property-based tests: hostile input must never crash the target parsers."""
import unittest

from sara.graph import is_ip
from sara.scope import Scope

try:
    from hypothesis import given, settings, strategies as st
except ImportError:
    given = None

if given is not None:
    class ParserFuzzTests(unittest.TestCase):
        @settings(max_examples=300, deadline=None)
        @given(st.text(max_size=300))
        def test_normalize_never_raises(self, target):
            self.assertIsInstance(Scope.normalize(target), str)

        @settings(max_examples=300, deadline=None)
        @given(st.text(max_size=300))
        def test_malformed_check_never_raises(self, target):
            self.assertIsInstance(Scope._malformed(target), str)

        @settings(max_examples=300, deadline=None)
        @given(st.text(max_size=100))
        def test_is_ip_never_raises(self, value):
            self.assertIsInstance(is_ip(value), bool)


if __name__ == "__main__":
    unittest.main()

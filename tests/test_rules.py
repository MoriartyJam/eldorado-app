"""Offline tests: python -m unittest discover tests"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("DATABASE_URL", "")  # do not connect on import

import index  # noqa: E402


class CommerceText(unittest.TestCase):
    def test_available_quantity(self):
        self.assertEqual(index.parse_commerce_text("MAP Price: $19.99\n1,234 Available"), 1234)
        self.assertEqual(index.parse_commerce_text("6 In Stock"), 6)
        self.assertEqual(index.parse_commerce_text("Qty: 3"), 3)

    def test_out_of_stock(self):
        self.assertEqual(index.parse_commerce_text("MAP Price: $5.00 Out of stock"), 0)

    def test_missing_quantity(self):
        self.assertIsNone(index.parse_commerce_text("no stock text"))
        with self.assertRaisesRegex(RuntimeError, "Available quantity was not found"):
            index.parse_commerce_text("MAP Price: $10.00")


class Rules(unittest.TestCase):
    def test_normalize_sku(self):
        self.assertEqual(index.normalize_sku("ELSAT7670"), "SAT7670")
        self.assertEqual(index.normalize_sku(" JO44022 "), "JO44022")

    def test_draft_reasons(self):
        draft = index.should_draft_for_source_error
        self.assertTrue(draft("Eldorado source URL is no longer available: https://x"))
        self.assertTrue(draft("Eldorado source URL is missing for Shopify SKU X"))
        self.assertTrue(draft("https://www.eldorado.net/product/replace-me-ftd2527-gr-ml-1"))
        self.assertTrue(draft("https://www.eldorado.net/REPLACE-ME-JO44020-1.html"))
        self.assertFalse(draft("SKU mismatch: Shopify has A, Eldorado page has B"))
        # Live page without a stock line: inventory 0, status kept, never DRAFT.
        self.assertFalse(draft("Available quantity was not found on the Eldorado page"))

    def test_retryable(self):
        self.assertTrue(index.is_retryable("Eldorado page did not load (timeout)"))
        self.assertTrue(index.is_retryable("invalid session id"))
        self.assertFalse(index.is_retryable("SKU mismatch"))

    def test_hmac(self):
        index.API_SECRET = "hush"
        from werkzeug.datastructures import ImmutableMultiDict
        import hashlib, hmac
        message = "shop=a.myshopify.com&timestamp=1"
        digest = hmac.new(b"hush", message.encode(), hashlib.sha256).hexdigest()
        good = ImmutableMultiDict([("shop", "a.myshopify.com"), ("timestamp", "1"), ("hmac", digest)])
        bad = ImmutableMultiDict([("shop", "b.myshopify.com"), ("timestamp", "1"), ("hmac", digest)])
        self.assertTrue(index.verify_query_hmac(good))
        self.assertFalse(index.verify_query_hmac(bad))


if __name__ == "__main__":
    unittest.main()

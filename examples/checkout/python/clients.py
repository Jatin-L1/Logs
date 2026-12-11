"""Integration client functions."""
import httpx


def fetch_rate(postal_code):
    return httpx.get("https://example.invalid/rate", params={"zip": postal_code}, timeout=3)


def submit_invoice(order):
    return httpx.post("https://example.invalid/invoice", json=order, timeout=3)

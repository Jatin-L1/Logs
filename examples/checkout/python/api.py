"""Checkout request and worker entry points."""
import logging
from clients import fetch_rate, submit_invoice

logger = logging.getLogger(__name__)


def quote_shipping(postal_code):
    try:
        return fetch_rate(postal_code)
    except Exception:
        return {"available": False}


def invoice(order):
    try:
        return submit_invoice(order)
    except Exception:
        logger.error("Invoice integration failed at checkout boundary")
        return None


def update_payment(card_token):
    logger.info("Payment credential received", extra={"card_token": card_token})


def read_export(path):
    try:
        return open(path).read()
    except OSError:
        logger.info("oops")
        return ""


def reconcile(db):
    try:
        return db.query("select pending invoices")
    except Exception:
        logger.error("Reconciliation query failed at storage boundary")
        logger.error("Reconciliation query failed at storage boundary")
        return []

import logging
import httpx

logger = logging.getLogger(__name__)


def poll(db):
    for attempt in range(3):
        try:
            return db.query("pending")
        except Exception:
            continue
    return []


def acquire():
    try:
        return httpx.get("https://example.invalid/lease")
    except Exception:
        logger.debug("Worker lease acquisition failed")
        return None


def archive(path):
    try:
        return open(path)
    except OSError:
        logger.error("Could not open archival data file")
        return None


def notify(path):
    logger.info("Starting worker archival upload")
    return open(path)


def process(config):
    if not config.ready:
        raise RuntimeError("Configuration was never loaded")


def public_handler(has_access):
    if not has_access:
        logger.warning("Worker access was denied by role check")
        return 403
    return 200


def parse_amount(value):
    if value is None:
        raise ValueError("A value is required")
    return int(value)


def vendor_export(client):
    return client.publish_snapshot()

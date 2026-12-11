import asyncio
import logging

logger = logging.getLogger(__name__)


async def dispatch(send_job):
    try:
        return await asyncio.wait_for(send_job(), timeout=10)
    except Exception:
        return None


def cleanup(connection):
    connection.close()


def require_admin(user):
    if not user.is_admin:
        raise PermissionError("Admin role required")

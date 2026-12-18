"""Monitor post-SMTP outcomes for this installation's tagged Mailjet mail."""

import time
from collections import Counter

import dramatiq
import httpx
import sentry_sdk

from fief.logger import logger
from fief.services.email.smtp import MAILJET_HOST, MAILJET_TAG, SMTP
from fief.tasks.base import email_provider, redis_broker

WINDOW = 3 * 86400
PAGE = 100
FAILURES = frozenset({"blocked", "softbounced", "hardbounced", "spam", "bounced"})


def report_failure(stage: str, reason: str, count: int = 1) -> None:
    # Never attach message contents, reset URLs, addresses or provider responses.
    with sentry_sdk.new_scope() as scope:
        scope.set_tag("email.stage", stage)
        scope.set_tag("email.failure", reason)
        scope.set_extra("failed_messages", count)
        scope.fingerprint = ["fief-email", stage, reason]
        sentry_sdk.capture_message(f"Fief email {stage}: {reason}", level="error")
    logger.error("Fief email failure", stage=stage, reason=reason, count=count)


def check_delivery(client: httpx.Client, cache) -> None:
    since = int(time.time()) - WINDOW
    # Scan overlapping windows so a message can transition from sent to bounced.
    # Bound the work per poll and report truncation instead of silently skipping it.
    counts: Counter[str] = Counter()
    try:
        for offset in range(0, 2000, PAGE):
            response = client.get(
                "https://api.mailjet.com/v3/REST/message",
                params={
                    "CustomID": MAILJET_TAG,
                    "FromTS": since,
                    "Limit": PAGE,
                    "Offset": offset,
                    "Sort": "ArrivedAt DESC",
                },
            )
            response.raise_for_status()
            rows = response.json()["Data"]
            for row in rows:
                status = row["Status"]
                if status not in FAILURES:
                    continue
                key = f"fief:mailjet:{int(row['ID'])}:{status}"
                if cache.set(key, "1", ex=WINDOW, nx=True):
                    counts[status] += 1
            if len(rows) < PAGE:
                break
        else:
            report_failure("monitor", "scan limit reached")
            return
    finally:
        for status, count in counts.items():
            report_failure("delivery", status, count)
    cache.set("fief:mailjet:last_success", int(time.time()), ex=900)
    logger.info("Mailjet delivery check completed", failures=sum(counts.values()))


@dramatiq.actor(queue_name="fief_delivery", priority=50, max_retries=0, max_age=300000)
def monitor_delivery() -> None:
    if not isinstance(email_provider, SMTP) or email_provider.host != MAILJET_HOST:
        return
    try:
        with httpx.Client(
            auth=(email_provider.username or "", email_provider.password or ""),
            timeout=5,
        ) as client:
            check_delivery(client, redis_broker.client)
    except Exception as exc:  # noqa: BLE001 - sanitize monitor failures
        # Next scheduled poll rechecks the entire window.
        report_failure("monitor", type(exc).__name__)

from datetime import UTC, datetime

from apscheduler.schedulers.blocking import BlockingScheduler
from apscheduler.triggers.cron import CronTrigger

from fief import tasks
from fief.services.email.smtp import MAILJET_HOST, SMTP
from fief.tasks.base import email_provider


def schedule():
    scheduler = BlockingScheduler()
    if isinstance(email_provider, SMTP) and email_provider.host == MAILJET_HOST:
        scheduler.add_job(
            tasks.monitor_delivery.send,
            CronTrigger.from_crontab("*/5 * * * *"),
            coalesce=True,
            next_run_time=datetime.now(UTC),
        )
    scheduler.add_job(
        tasks.cleanup.send,
        CronTrigger.from_crontab("0 0 * * *"),
    )
    scheduler.add_job(
        tasks.heartbeat.send,
        CronTrigger.from_crontab("0 0 * * *"),
    )
    try:
        scheduler.start()
    except KeyboardInterrupt:
        scheduler.shutdown()

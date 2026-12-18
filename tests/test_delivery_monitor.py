from unittest.mock import AsyncMock, Mock, call, patch

import fakeredis
import httpx
import pytest

from fief import scheduler
from fief.services.email.smtp import MAILJET_HOST, MAILJET_TAG, SMTP
from fief.tasks import delivery
from fief.tasks.forgot_password import OnAfterForgotPasswordTask


@pytest.mark.parametrize("host", [MAILJET_HOST, "smtp.example.com"])
def test_only_mailjet_receives_tracking_header(host, smtplib_mock):
    SMTP(host).send_email(
        sender=("sender@example.com", None),
        recipient=("private@example.com", None),
        subject="reset",
        html="private",
    )
    message = (
        smtplib_mock.return_value.__enter__.return_value.send_message.call_args.args[0]
    )
    assert message.get("X-MJ-CustomID") == (
        MAILJET_TAG if host == MAILJET_HOST else None
    )


def test_delivery_failures_are_grouped_once_and_status_changes_are_visible(monkeypatch):
    cache = fakeredis.FakeRedis()
    monkeypatch.setattr(delivery, "PAGE", 3)
    rows = [
        {"ID": i, "Status": status, "Subject": "private"}
        for i, status in enumerate(
            [
                "sent",
                "blocked",
                "blocked",
                "clicked",
                "softbounced",
                "hardbounced",
                "opened",
            ]
        )
    ]

    def request(req):
        assert req.url.params["CustomID"] == MAILJET_TAG
        offset = int(req.url.params["Offset"])
        return httpx.Response(200, json={"Data": rows[offset : offset + 3]})

    with (
        httpx.Client(transport=httpx.MockTransport(request)) as client,
        patch.object(delivery, "report_failure") as report,
    ):
        delivery.check_delivery(client, cache)
        assert report.call_args_list == [
            call("delivery", "blocked", 2),
            call("delivery", "softbounced", 1),
            call("delivery", "hardbounced", 1),
        ]
        assert cache.ttl("fief:mailjet:last_success") > 0
        report.reset_mock()
        delivery.check_delivery(client, cache)
        report.assert_not_called()
        rows[0]["Status"] = "hardbounced"
        delivery.check_delivery(client, cache)
        report.assert_called_once_with("delivery", "hardbounced", 1)


def test_provider_outage_is_visible_without_response_or_credentials(monkeypatch):
    monkeypatch.setattr(
        delivery, "email_provider", SMTP(MAILJET_HOST, "user", "secret")
    )
    with (
        patch.object(
            delivery, "check_delivery", side_effect=httpx.ReadTimeout("sensitive")
        ),
        patch.object(delivery.sentry_sdk, "capture_message") as capture,
    ):
        delivery.monitor_delivery()
        capture.assert_called_once_with(
            "Fief email monitor: ReadTimeout", level="error"
        )


def test_task_failure_preserves_retry_without_reporting_payload():
    task = OnAfterForgotPasswordTask()
    task.run = AsyncMock(side_effect=ValueError("sensitive"))
    with (
        patch.object(delivery.sentry_sdk, "capture_message") as capture,
        pytest.raises(ValueError),
    ):
        task("user", "sensitive")
    capture.assert_called_once_with(
        "Fief email on_after_forgot_password: ValueError", level="error"
    )


@pytest.mark.parametrize("host", [MAILJET_HOST, "smtp.example.com"])
def test_schedule_only_for_mailjet(monkeypatch, host):
    mock = Mock()
    monkeypatch.setattr(scheduler, "BlockingScheduler", lambda: mock)
    monkeypatch.setattr(scheduler, "email_provider", SMTP(host))
    scheduler.schedule()
    jobs = [
        c
        for c in mock.add_job.call_args_list
        if c.args[0] == delivery.monitor_delivery.send
    ]
    assert len(jobs) == int(host == MAILJET_HOST)

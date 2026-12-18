import asyncio
import contextlib
import uuid
from collections.abc import AsyncGenerator, Callable
from typing import ClassVar
from urllib.parse import quote, urlparse

import dramatiq
import jinja2
from dramatiq.brokers.redis import RedisBroker
from dramatiq.middleware import CurrentMessage
from pydantic import UUID4
from sqlalchemy.orm import selectinload

from fief.crypto.verify_code import generate_verify_code
from fief.db import AsyncSession
from fief.db.main import get_single_main_async_session
from fief.logger import logger
from fief.middlewares.locale import BabelMiddleware, get_babel_middleware_kwargs
from fief.models import Brand, EmailVerification, Tenant, User
from fief.models.generics import BaseModel
from fief.paths import EMAIL_TEMPLATES_DIRECTORY
from fief.repositories import (
    BrandRepository,
    EmailTemplateRepository,
    EmailVerificationRepository,
    TenantRepository,
    UserRepository,
)
from fief.services.email import EmailProvider
from fief.services.email_template.renderers import (
    EmailSubjectRenderer,
    EmailTemplateRenderer,
)
from fief.settings import settings

redis_parameters = urlparse(settings.redis_url)
redis_broker = RedisBroker(
    host=redis_parameters.hostname,
    port=redis_parameters.port,
    username=redis_parameters.username,
    password=redis_parameters.password,
    # Heroku Redis with TLS use self-signed certs, so we need to tinker a bit
    ssl=redis_parameters.scheme == "rediss",
    ssl_cert_reqs=None,
)
redis_broker.add_middleware(CurrentMessage())
dramatiq.set_broker(redis_broker)


SendTask = Callable[..., None]


def send_task(task: dramatiq.Actor, *args, **kwargs):
    logger.debug("Send task", task=task.actor_name)
    task.send(*args, **kwargs)


email_provider = settings.get_email_provider()


class TaskError(Exception):
    pass


class ObjectDoesNotExistTaskError(TaskError):
    def __init__(self, object_type: type[BaseModel], id: str):
        super().__init__(f"{object_type.__name__} with id {id} does not exist.")


class TaskBase:
    __name__: ClassVar[str]

    def __init__(
        self,
        get_main_session: Callable[
            ..., contextlib.AbstractAsyncContextManager[AsyncSession]
        ] = get_single_main_async_session,
        email_provider: EmailProvider = email_provider,
        send_task: SendTask = send_task,
    ) -> None:
        self.get_main_session = get_main_session
        self.email_provider = email_provider
        self.send_task = send_task

        self.jinja_env = jinja2.Environment(
            loader=jinja2.FileSystemLoader(EMAIL_TEMPLATES_DIRECTORY), autoescape=True
        )
        self.jinja_env.add_extension("jinja2.ext.i18n")

    def __call__(self, *args, **kwargs):
        with asyncio.Runner() as runner:
            BabelMiddleware(app=None, **get_babel_middleware_kwargs())
            logger.info("Start task", task=self.__name__)
            try:
                result = runner.run(self.run(*args, **kwargs))
            except Exception as exc:
                if self.__name__ in {
                    "on_after_register",
                    "on_after_forgot_password",
                    "on_email_verification_requested",
                    "on_mfa_state_changed",
                }:
                    from fief.tasks.delivery import report_failure

                    report_failure(self.__name__, type(exc).__name__)
                raise
            logger.info("Done task", task=self.__name__)
            return result

    async def _get_user(self, user_id: UUID4) -> User:
        async with self.get_main_session() as session:
            repository = UserRepository(session)
            user = await repository.get_by_id(user_id)
            if user is None:
                raise TaskError()
            return user

    async def _get_tenant(self, tenant_id: UUID4) -> Tenant:
        async with self.get_main_session() as session:
            repository = TenantRepository(session)
            tenant = await repository.get_by_id(
                tenant_id, (selectinload(Tenant.email_domain),)
            )
            if tenant is None:
                raise TaskError()
            return tenant

    async def _get_brand(self, brand_id: str | None) -> Brand | None:
        if brand_id is None:
            return None
        async with self.get_main_session() as session:
            repository = BrandRepository(session)
            return await repository.get_by_id(
                uuid.UUID(brand_id), (selectinload(Brand.email_domain),)
            )

    @staticmethod
    def _resolve_email_sender(
        tenant: Tenant, brand: Brand | None
    ) -> tuple[str, str | None]:
        if brand is None:
            return tenant.get_email_sender()
        return brand.get_email_sender(fallback_tenant=tenant)

    async def _create_email_verification_code(
        self, user_id: UUID4, email: str
    ) -> str:
        """Mint a fresh email-verification row for ``user_id`` and return the
        plaintext code (the hash is what we store). Welcome delivery and its
        retries must not revoke an already delivered verification link. Explicit
        resends replace pending codes; successful verification consumes them all."""
        code, code_hash = generate_verify_code()
        async with self.get_main_session() as session:
            repository = EmailVerificationRepository(session)
            await repository.create(
                EmailVerification(code=code_hash, email=email, user_id=user_id)
            )
        return code

    async def _resolve_auth_base_url(self, brand: Brand | None) -> str | None:
        """The https origin that serves the Fief auth app for this email's
        brand (e.g. ``https://members.lightnvr.com``). Falls back to the
        default brand's host when no brand is in context."""
        host: str | None = None
        if brand is not None:
            host = brand.host
        else:
            async with self.get_main_session() as session:
                default_brand = await BrandRepository(session).get_default()
                host = default_brand.host if default_brand is not None else None
        if not host:
            return None
        return f"https://{host}"

    def _build_verify_url(
        self, base_url: str | None, tenant: Tenant, code: str
    ) -> str | None:
        """One-click activation link for the sessionless ``auth:verify_email_link``
        route. Non-default tenants are served under a ``/{slug}`` path prefix."""
        if base_url is None:
            return None
        prefix = "" if tenant.default else f"/{tenant.slug}"
        return f"{base_url}{prefix}/verify-link?code={quote(code)}"

    @contextlib.asynccontextmanager
    async def _get_email_template_renderer(
        self,
    ) -> AsyncGenerator[EmailTemplateRenderer, None]:
        async with self.get_main_session() as session:
            repository = EmailTemplateRepository(session)
            yield EmailTemplateRenderer(repository)

    @contextlib.asynccontextmanager
    async def _get_email_subject_renderer(
        self,
    ) -> AsyncGenerator[EmailSubjectRenderer, None]:
        async with self.get_main_session() as session:
            repository = EmailTemplateRepository(session)
            yield EmailSubjectRenderer(repository)

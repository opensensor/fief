import time
import uuid

from fastapi import Request
from furl import furl
from jwcrypto import jwt
from pydantic import UUID4

from fief import schemas
from fief.crypto.password import PasswordHelper
from fief.crypto.signed_claims import read_signed_claims
from fief.crypto.verify_code import generate_verify_code, get_verify_code_hash
from fief.dependencies.webhooks import TriggerWebhooks
from fief.locale import gettext_lazy as _
from fief.logger import AuditLogger
from fief.models import (
    AuditLogMessage,
    EmailVerification,
    Tenant,
    User,
    UserField,
    UserFieldValue,
)
from fief.repositories import (
    BrandRepository,
    EmailVerificationRepository,
    UserRepository,
)
from fief.services.password import PasswordValidation
from fief.services.security.breached_passwords import BreachedPasswordChecker
from fief.services.user_roles import UserRolesService
from fief.services.webhooks.models import (
    UserCreated,
    UserForgotPasswordRequested,
    UserPasswordReset,
    UserUpdated,
)
from fief.settings import settings
from fief.tasks import (
    SendTask,
    on_after_forgot_password,
    on_after_register,
    on_email_verification_requested,
)

RESET_PASSWORD_TOKEN_AUDIENCE = "fief:reset"
RESET_TOKEN_LIFETIME = 30 * 60
RESET_TOKEN_TYPE = "fief-reset+jwt"


class UserManagerError(Exception):
    pass


class UserDoesNotExistError(UserManagerError):
    pass


class UserAlreadyExistsError(UserManagerError):
    pass


class UserInactiveError(UserManagerError):
    pass


class InvalidEmailVerificationCodeError(UserManagerError):
    pass


class InvalidResetPasswordTokenError(UserManagerError):
    pass


class InvalidPasswordError(UserManagerError):
    def __init__(self, messages: list[str]) -> None:
        super().__init__(messages)
        self.messages = messages


class BreachedPasswordError(InvalidPasswordError):
    """Password rejected because it appears in the HIBP breach corpus.

    Subclass of :class:`InvalidPasswordError` so existing
    ``except InvalidPasswordError`` handlers keep working unchanged. New
    handlers that want to surface a distinct error code (e.g.
    ``password_breached``) can branch on the subclass.
    """


class UserManager:
    def __init__(
        self,
        *,
        password_helper: PasswordHelper,
        user_repository: UserRepository,
        email_verification_repository: EmailVerificationRepository,
        user_fields: list[UserField],
        send_task: SendTask,
        audit_logger: AuditLogger,
        trigger_webhooks: TriggerWebhooks,
        user_roles: UserRolesService,
        breached_password_checker: BreachedPasswordChecker,
    ):
        self.password_helper = password_helper
        self.user_repository = user_repository
        self.email_verification_repository = email_verification_repository
        self.user_fields = user_fields
        self.send_task = send_task
        self.audit_logger = audit_logger
        self.trigger_webhooks = trigger_webhooks
        self.user_roles = user_roles
        self.breached_password_checker = breached_password_checker

    async def get(self, id: UUID4, tenant: UUID4) -> User:
        user = await self.user_repository.get_by_id_and_tenant(id, tenant)

        if user is None:
            raise UserDoesNotExistError()

        return user

    async def get_by_email(self, user_email: str, tenant: UUID4) -> User:
        user = await self.user_repository.get_by_email_and_tenant(user_email, tenant)

        if user is None:
            raise UserDoesNotExistError()

        return user

    async def create(
        self,
        user_create: schemas.user.UserCreate[schemas.user.UF],
        tenant: UUID4,
        *,
        request: Request | None = None,
    ) -> User:
        await self.validate_password(user_create.password, user_create)

        try:
            await self.get_by_email(user_create.email, tenant)
            raise UserAlreadyExistsError()  # noqa: TRY301
        except UserDoesNotExistError:
            pass

        hashed_password = self.password_helper.hash(user_create.password)
        user = User(
            **user_create.model_dump(exclude={"password", "fields", "tenant_id"}),
            hashed_password=hashed_password,
            tenant_id=tenant,
        )

        user = await self.user_repository.create(user)
        await self.user_repository.session.refresh(user)

        for user_field in self.user_fields:
            user_field_value = UserFieldValue(user_field=user_field)
            try:
                value = user_create.fields.get_value(user_field.slug)
                if value is not None:
                    user_field_value.value = value
                    user.user_field_values.append(user_field_value)
            except AttributeError:
                default = user_field.get_default()
                if default is not None:
                    user_field_value.value = default
                    user.user_field_values.append(user_field_value)

        await self.user_repository.update(user)
        await self.on_after_register(user, request=request)

        return user

    async def request_verify_email(
        self, user: User, email: str, *, request: Request | None = None
    ) -> None:
        if not user.is_active:
            raise UserInactiveError()

        if user.email != email:
            try:
                await self.get_by_email(email, user.tenant_id)
                raise UserAlreadyExistsError()  # noqa: TRY301
            except UserDoesNotExistError:
                pass

        await self.email_verification_repository.delete_by_user(user.id)
        code, code_hash = generate_verify_code()
        email_verification = EmailVerification(code=code_hash, email=email, user=user)
        email_verification = await self.email_verification_repository.create(
            email_verification
        )

        await self.on_after_request_verify_email(
            email_verification, code, request=request
        )

    async def verify_email(
        self, user: User, code: str, *, request: Request | None = None
    ) -> User:
        if not user.is_active:
            raise UserInactiveError()

        code_hash = get_verify_code_hash(code)
        email_verification = (
            await self.email_verification_repository.get_by_code_and_user(
                code_hash, user.id
            )
        )
        if email_verification is None:
            raise InvalidEmailVerificationCodeError()

        user.email = email_verification.email
        user.email_verified = True
        await self.user_repository.update(user)

        await self.email_verification_repository.delete_by_user(user.id)

        return user

    async def verify_email_by_code(
        self,
        code: str,
        *,
        tenant_id: UUID4 | None = None,
        request: Request | None = None,
    ) -> User:
        """Verify an email from a one-click activation link.

        Unlike :meth:`verify_email`, this identifies the user from the code
        alone (``EmailVerification.code`` is globally unique), so it works
        without an authenticated session — the code itself, delivered to the
        address, is the proof of ownership. ``tenant_id``, when provided,
        scopes the lookup so a code can only verify a user of the current
        tenant.
        """
        code_hash = get_verify_code_hash(code)
        email_verification = await self.email_verification_repository.get_by_code(
            code_hash
        )
        if email_verification is None or email_verification.is_expired:
            raise InvalidEmailVerificationCodeError()

        user = email_verification.user
        if tenant_id is not None and user.tenant_id != tenant_id:
            raise InvalidEmailVerificationCodeError()

        user.email = email_verification.email
        user.email_verified = True
        await self.user_repository.update(user)

        await self.email_verification_repository.delete_by_user(user.id)

        return user

    async def forgot_password(
        self, user: User, *, request: Request | None = None
    ) -> None:
        if not user.is_active:
            raise UserInactiveError()

        now = int(time.time())
        claims = {
            "iat": now,
            "exp": now + RESET_TOKEN_LIFETIME,
            "iss": user.tenant.get_host(),
            "sub": str(user.id),
            "password_fgpt": self.password_helper.hash(user.hashed_password),
            "aud": RESET_PASSWORD_TOKEN_AUDIENCE,
        }
        signing_key = user.tenant.get_sign_jwk()
        token = jwt.JWT(
            header={"alg": "RS256", "kid": signing_key["kid"], "typ": RESET_TOKEN_TYPE},
            claims=claims,
        )
        token.make_signed_token(signing_key)

        await self.on_after_forgot_password(user, token.serialize(), request=request)

    @staticmethod
    def read_reset_token(token: str, tenant: Tenant) -> tuple[uuid.UUID, str]:
        try:
            claims = read_signed_claims(
                token,
                tenant.get_sign_jwk(),
                tenant.get_host(),
                purpose=RESET_TOKEN_TYPE,
                max_age=RESET_TOKEN_LIFETIME,
            )
            fingerprint = claims.get("password_fgpt")
            if claims.get("aud") != RESET_PASSWORD_TOKEN_AUDIENCE or not isinstance(
                fingerprint, str
            ):
                raise InvalidResetPasswordTokenError()
            return uuid.UUID(claims["sub"]), fingerprint
        except ValueError as exc:
            raise InvalidResetPasswordTokenError() from exc

    async def reset_password(
        self,
        token: str,
        password: str,
        tenant: Tenant,
        *,
        request: Request | None = None,
    ) -> User:
        parsed_id, password_fingerprint = self.read_reset_token(token, tenant)
        user = await self.get(parsed_id, tenant.id)

        valid_password_fingerprint, _ = self.password_helper.verify_and_update(
            user.hashed_password, password_fingerprint
        )
        if not valid_password_fingerprint:
            raise InvalidResetPasswordTokenError()

        if not user.is_active:
            raise UserInactiveError()

        previous_hash = user.hashed_password
        await self.validate_password(password, user, tenant=tenant)
        replacement = self.password_helper.hash(password)
        if not await self.user_repository.replace_password(
            user, previous_hash, replacement
        ):
            raise InvalidResetPasswordTokenError()

        await self.on_after_reset_password(user, request=request)

        return user

    async def update(
        self,
        user_update: schemas.user.UserUpdate[schemas.user.UF],
        user: User,
        *,
        tenant: Tenant | None = None,
        request: Request | None = None,
    ) -> User:
        user = await self.set_user_attributes(
            user,
            **user_update.model_dump(exclude_unset=True, exclude={"fields"}),
            tenant=tenant,
        )

        if user_update.fields is not None:
            for user_field in self.user_fields:
                existing_user_field_value = user.get_user_field_value(user_field)
                # Update existing value
                if existing_user_field_value is not None:
                    try:
                        value = user_update.fields.get_value(user_field.slug)
                        if value is not None:
                            existing_user_field_value.value = value
                    except AttributeError:
                        pass
                # Create new value
                else:
                    user_field_value = UserFieldValue(user_field=user_field)
                    try:
                        value = user_update.fields.get_value(user_field.slug)
                        if value is not None:
                            user_field_value.value = value
                            user.user_field_values.append(user_field_value)
                    except AttributeError:
                        default = user_field.get_default()
                        if default is not None:
                            user_field_value.value = default
                            user.user_field_values.append(user_field_value)

        await self.user_repository.update(user)
        await self.on_after_update(user, request=request)

        return user

    async def change_password(
        self,
        password: str,
        user: User,
        *,
        request: Request | None = None,
    ) -> User:
        user = await self.set_user_attributes(user, password=password)
        await self.user_repository.update(user)
        await self.on_after_update(user, request=request)
        return user

    async def _get_brand_id_from_request(self, request: Request | None) -> str | None:
        if request is None:
            return None
        host = request.url.hostname
        if not host:
            return None
        repository = BrandRepository(self.user_repository.session)
        brand = await repository.get_by_host(host)
        return str(brand.id) if brand is not None else None

    async def on_after_register(self, user: User, *, request: Request | None = None):
        self.audit_logger(AuditLogMessage.USER_REGISTERED, subject_user_id=user.id)
        self.trigger_webhooks(UserCreated, user, schemas.user.UserRead)
        await self.user_roles.add_default_roles(user, run_in_worker=False)
        brand_id = await self._get_brand_id_from_request(request)
        self.send_task(on_after_register, str(user.id), brand_id)

    async def on_after_update(self, user: User, *, request: Request | None = None):
        self.audit_logger(AuditLogMessage.USER_UPDATED, subject_user_id=user.id)
        self.trigger_webhooks(UserUpdated, user, schemas.user.UserRead)

    async def on_after_request_verify_email(
        self,
        email_verification: EmailVerification,
        code: str,
        *,
        request: Request | None = None,
    ):
        self.audit_logger(
            AuditLogMessage.USER_EMAIL_VERIFY_REQUESTED,
            subject_user_id=email_verification.user_id,
            email=email_verification.email,
        )
        # TODO: Webhook

        brand_id = await self._get_brand_id_from_request(request)
        self.send_task(
            on_email_verification_requested,
            str(email_verification.id),
            code,
            brand_id,
        )

    async def on_after_forgot_password(
        self, user: User, token: str, *, request: Request | None = None
    ):
        self.audit_logger(
            AuditLogMessage.USER_FORGOT_PASSWORD_REQUESTED, subject_user_id=user.id
        )
        self.trigger_webhooks(UserForgotPasswordRequested, user, schemas.user.UserRead)

        assert request is not None
        reset_url = furl(user.tenant.url_for(request, "reset:reset"))
        reset_url.add(query_params={"token": token})
        brand_id = await self._get_brand_id_from_request(request)
        self.send_task(
            on_after_forgot_password,
            str(user.id),
            reset_url.url,
            brand_id,
        )

    async def on_after_reset_password(
        self, user: User, *, request: Request | None = None
    ) -> None:
        self.audit_logger(AuditLogMessage.USER_PASSWORD_RESET, subject_user_id=user.id)
        self.trigger_webhooks(UserPasswordReset, user, schemas.user.UserRead)

    async def authenticate(
        self, email: str, password: str, tenant: UUID4
    ) -> User | None:
        try:
            user = await self.get_by_email(email, tenant)
        except UserDoesNotExistError:
            # Run the hasher to mitigate timing attack
            # Inspired from Django: https://code.djangoproject.com/ticket/20760
            self.password_helper.hash(password)
            return None

        verified, updated_password_hash = self.password_helper.verify_and_update(
            password, user.hashed_password
        )
        if not verified:
            return None
        # Update password hash to a more robust one if needed
        if updated_password_hash is not None:
            user.hashed_password = updated_password_hash
            await self.user_repository.update(user)

        return user

    async def validate_password(
        self,
        password: str,
        user: schemas.user.UserCreate | User,
        tenant: Tenant | None = None,
    ) -> None:
        password_validation = PasswordValidation.validate(
            password,
            min_length=settings.password_min_length,
            min_score=settings.password_min_score,
        )
        if not password_validation.valid:
            raise InvalidPasswordError(password_validation.messages)

        # SEC-2: HIBP k-anonymity check, layered AFTER zxcvbn so weak
        # passwords short-circuit before we waste a network round-trip.
        # Fail-OPEN paths inside the checker return False so password
        # changes never break when HIBP is unavailable.
        if await self.breached_password_checker.is_breached(password, tenant):
            self.audit_logger(
                AuditLogMessage.USER_PASSWORD_BREACHED_REJECTED,
                subject_user_id=user.id if hasattr(user, "id") else None,
                extra={
                    "tenant_id": str(tenant.id) if tenant is not None else None
                },
            )
            raise BreachedPasswordError(
                [
                    _(
                        "This password has appeared in a known data breach. "
                        "Please pick another."
                    )
                ]
            )

    async def set_user_attributes(
        self,
        user: User,
        *,
        email: str | None = None,
        password: str | None = None,
        tenant: Tenant | None = None,
        **kwargs,
    ) -> User:
        if email is not None and user.email != email:
            try:
                await self.get_by_email(email, user.tenant_id)
                raise UserAlreadyExistsError()  # noqa: TRY301
            except UserDoesNotExistError:
                user.email = email

        if password is not None:
            await self.validate_password(password, user, tenant=tenant)
            user.hashed_password = self.password_helper.hash(password)

        for field, value in kwargs.items():
            setattr(user, field, value)

        return user

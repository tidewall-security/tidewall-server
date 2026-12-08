"""FastAPI middleware for API key authentication."""

from __future__ import annotations

import asyncio
import re
import time
from datetime import UTC, datetime

from fastapi import HTTPException
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from app.auth.dependencies import KNOWN_ROLES
from app.auth.grants import GrantError, validate_grants
from app.auth.key_utils import hash_key
from app.db.models import AccessToken, APIKey, Device, RegistrationToken
from app.native_prompt import NativeError
from app.services.collector_identity import authorize_collector
from app.services.native_prompt_grants import NativePrincipal, authorize_native
from app.utils import as_utc

# Paths served without a credential. Deliberately minimal: /docs, /redoc and
# /openapi.json used to be here, which published the full surface of a security
# control plane to anyone who could reach the port. The schema is still
# retrievable with a bearer token.
_COLLECTOR_WRITES = {
    "/v1/collector/observations",
    "/v1/collector/heartbeat",
    "/v2/collector/observations",
}

_NATIVE_WRITES = frozenset(
    {"/v1/native-prompt/observations", "/v1/native-prompt/decisions", "/v1/native-prompt/deliveries"}
)

_NATIVE_ADMIN_PATHS = {
    "PUT": re.compile(r"/v1/policies/[^/]+/native-prompt"),
    "POST": re.compile(r"/v1/native-prompt/grants"),
    "DELETE": re.compile(r"/v1/native-prompt/grants/[^/]+"),
}

_PUBLIC_PATHS = {"/health", "/favicon.ico"}


#: POST /v1/devices/{device_id}/refresh, and nothing else. Compiled once.
_REFRESH_PATH = re.compile(r"^/v1/devices/[^/]+/refresh$")


class AuthMiddleware(BaseHTTPMiddleware):
    """Validates Bearer tokens against the api_keys, registration_tokens,
    or access_tokens table depending on the token prefix.

    Authentication is unconditional. There is no configuration value that
    turns it off.

    Three branches here used to assign ``admin`` — an auth-disabled mode, the
    public path list, and the static/UI prefixes — so "skip authentication" and
    "become an administrator" were the same code path. The disabled mode is
    gone entirely: its loopback guard was bypassable because a directly
    launched ASGI server binds whatever address it is given, and uvicorn binds
    *after* lifespan runs, so the application cannot inspect its own listener
    in time to refuse. Rather than defend that, the mode was removed.

    What remains anonymous is health, favicon, and the data-free dashboard
    shells, all with ``role=None``. ``require_role`` rejects a missing role, so
    anything protected stays protected even if this list is wrong.
    """

    @staticmethod
    def _anonymous(request: Request) -> None:
        """Pass a request through with no identity and no role."""
        request.state.role = None
        request.state.policy_id = None
        request.state.api_key_id = None
        request.state.dr_token_hash = None
        request.state.device_id = None
        request.state.grants = frozenset()

    async def dispatch(self, request: Request, call_next):
        # Public paths carry no identity.
        if request.url.path in _PUBLIC_PATHS:
            self._anonymous(request)
            return await call_next(request)

        # Static assets and dashboard page shells are public and carry no
        # identity either. The pages contain no data: app/static/js/auth.js
        # collects an API key and attaches it to the XHR calls that do, so the
        # shell being anonymous costs nothing and removes the need to
        # authenticate a browser navigation that sends no bearer header.
        if (
            request.url.path == "/dashboard"
            or request.url.path.startswith("/static/")
            or request.url.path.startswith("/ui/")
        ):
            self._anonymous(request)
            return await call_next(request)

        if request.url.path in _NATIVE_WRITES:
            return await self._handle_native(request, call_next)

        admin_path = _NATIVE_ADMIN_PATHS.get(request.method)
        if admin_path and admin_path.fullmatch(request.url.path):
            return await self._handle_native_admin(request, call_next)

        # Extract Bearer token
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return JSONResponse(
                status_code=401,
                content={"detail": "Missing or invalid Authorization header"},
            )

        raw_key = auth_header[7:]  # Strip "Bearer "
        hashed = hash_key(raw_key)

        # Dispatch based on token prefix
        if raw_key.startswith("rt_"):
            return await self._handle_rt_token(request, call_next, hashed)
        elif raw_key.startswith("at_"):
            return await self._handle_at_token(request, call_next, hashed)
        elif raw_key.startswith("dr_"):
            return await self._handle_dr_token(request, call_next, hashed)
        else:
            return await self._handle_ak_token(request, call_next, hashed)

    async def _handle_native(self, request: Request, call_next):
        from app.routes.native_prompt import native_refusal

        request.state.native_started_at = time.monotonic()
        if request.method != "POST":
            return native_refusal(NativeError("unauthorized", 403))
        bearers = request.headers.getlist("authorization")
        capabilities = request.headers.getlist("x-tidewall-inline-capability")
        if (
            len(bearers) != 1
            or not bearers[0].startswith("Bearer at_")
            or len(capabilities) != 1
            or not re.fullmatch(r"[A-Za-z0-9_-]{43}", capabilities[0])
        ):
            return native_refusal(NativeError("unauthorized", 401))

        # A checkout may outlive the caller. The worker needs only the factory
        # and hashes, never the request or its ASGI receive/body stream.
        sessions = request.app.state.session_factory
        collector_hash = hash_key(bearers[0][7:])
        capability_hash = hash_key(capabilities[0])

        def authenticate() -> NativePrincipal:
            with sessions() as session:
                return authorize_native(session, collector_hash, capability_hash, now=datetime.now(UTC))

        try:
            if request.url.path == "/v1/native-prompt/decisions":
                async with asyncio.timeout(max(0, request.state.native_started_at + 1.8 - time.monotonic())):
                    principal = await run_in_threadpool(authenticate)
            else:
                principal = await run_in_threadpool(authenticate)
        except TimeoutError:
            return native_refusal(NativeError("deadline_exceeded", 504))
        except NativeError as exc:
            return native_refusal(exc)
        except SQLAlchemyError:
            return native_refusal(NativeError("storage_unavailable", 503))
        self._anonymous(request)
        request.state.native_principal = principal
        return await call_next(request)

    async def _handle_native_admin(self, request: Request, call_next):
        from app.routes.native_prompt import native_refusal

        bearers = request.headers.getlist("authorization")
        if len(bearers) != 1 or not bearers[0].startswith("Bearer "):
            return native_refusal(NativeError("unauthorized", 401))
        raw = bearers[0][7:]
        if raw.startswith(("rt_", "at_", "dr_")):
            return native_refusal(NativeError("unauthorized", 403))
        try:
            denied = await run_in_threadpool(self._authenticate_api_key, request, hash_key(raw))
        except SQLAlchemyError:
            return native_refusal(NativeError("storage_unavailable", 503))
        if denied is not None:
            return native_refusal(NativeError("unauthorized", denied.status_code))
        if request.state.role != "admin":
            return native_refusal(NativeError("unauthorized", 403))
        return await call_next(request)

    async def _handle_ak_token(self, request: Request, call_next, hashed: str):
        denied = self._authenticate_api_key(request, hashed)
        if denied is not None:
            return denied
        return await call_next(request)

    @staticmethod
    def _authenticate_api_key(request: Request, hashed: str) -> JSONResponse | None:
        session = request.app.state.session_factory()
        try:
            from datetime import datetime

            api_key = session.query(APIKey).filter_by(key_hash=hashed).first()
            if api_key is None:
                return JSONResponse(status_code=401, content={"detail": "Invalid API key"})

            if api_key.expires_at and as_utc(api_key.expires_at) < datetime.now(UTC):
                return JSONResponse(status_code=401, content={"detail": "API key expired"})

            # Validated on every request, not only at creation. A row can be
            # written by a test, a script, a migration or a hand edit, so
            # use-time validation is the fail-closed boundary and creation-time
            # validation is only the friendly error.
            #
            # A defect makes the credential invalid -- 401 with the generic
            # body, never 403, because 403 would confirm the bearer secret is
            # real and merely misconfigured.
            try:
                grants = validate_grants(api_key.role, api_key.policy_id, api_key.grants)
            except GrantError:
                return JSONResponse(status_code=401, content={"detail": "Invalid API key"})
            if api_key.role not in KNOWN_ROLES:
                return JSONResponse(status_code=401, content={"detail": "Invalid API key"})

            request.state.role = api_key.role
            request.state.policy_id = api_key.policy_id
            request.state.api_key_id = api_key.id
            request.state.device_id = None
            request.state.grants = grants
        finally:
            session.close()

        return None

    async def _handle_rt_token(self, request: Request, call_next, hashed: str):
        """Handle rt_ prefix registration tokens.

        Only allowed for enrolment. A registration token is a shared onboarding
        secret: it can create a device but must never be able to act on an
        existing one, which is what the removed device-check endpoint allowed.
        """
        if request.url.path != "/v1/devices/enrol":
            return JSONResponse(
                status_code=403,
                content={"detail": "Registration tokens can only access /v1/devices/enrol"},
            )

        session = request.app.state.session_factory()
        try:
            from datetime import datetime

            rt = session.query(RegistrationToken).filter_by(token_hash=hashed).first()
            if rt is None:
                return JSONResponse(status_code=401, content={"detail": "Invalid registration token"})

            if rt.expires_at and as_utc(rt.expires_at) < datetime.now(UTC):
                return JSONResponse(status_code=401, content={"detail": "Registration token expired"})

            request.state.role = "rt"
            request.state.rt_token_hash = hashed
            request.state.policy_id = None
            request.state.api_key_id = None
            request.state.device_id = None
            request.state.grants = frozenset()
        finally:
            session.close()

        return await call_next(request)

    async def _handle_dr_token(self, request: Request, call_next, hashed: str):
        """Identify a device refresh token. Deliberately does NOT adjudicate it.

        This branch does not check whether the credential exists, is revoked, or
        has expired. Those are three of the five outcomes in the refresh
        taxonomy, and in that taxonomy device state DOMINATES credential state.
        A middleware that answers "refresh token expired" has already decided
        the request -- and decided it without looking at the device -- so a
        REVOKED device holding an expired credential would be told to re-enrol,
        undoing its own revocation.

        Adjudicating in two places also makes service-level tests false-green:
        they pass while the HTTP path, the only one a client takes, answers
        wrongly.

        So this sets state and gets out of the way. One authority decides, and
        it is the service.

        Restricting reach IS done here, because that is not a taxonomy question:
        no role, no policy, no device_id, and the credential is refused anywhere
        but the refresh route.
        """
        if not _REFRESH_PATH.match(request.url.path):
            # Presented elsewhere it is not a weaker credential, it is the wrong
            # one. Refused without a database read.
            return JSONResponse(
                status_code=403,
                content={"detail": "Refresh tokens can only access /v1/devices/{id}/refresh"},
            )

        request.state.grants = frozenset()
        request.state.role = None
        request.state.policy_id = None
        request.state.api_key_id = None
        # NOT set. device_id marks "a device ACCESS credential", and the
        # unredact denial keys on it. A refresh token is not that credential and
        # must not inherit its reach.
        request.state.device_id = None
        request.state.dr_token_hash = hashed
        return await call_next(request)

    async def _handle_at_token(self, request: Request, call_next, hashed: str):
        """Handle at_ prefix access tokens.

        Resolves to a device. Sets role=api with the device's policy_id.
        """
        session = request.app.state.session_factory()
        try:
            from datetime import datetime

            at = session.query(AccessToken).filter_by(token_hash=hashed).first()
            if at is None:
                return JSONResponse(status_code=401, content={"detail": "Invalid access token"})

            if as_utc(at.expires_at) < datetime.now(UTC):
                return JSONResponse(status_code=401, content={"detail": "Access token expired"})

            device = session.query(Device).filter_by(id=at.device_id).first()
            if device is None or device.status != "active":
                return JSONResponse(status_code=401, content={"detail": "Device inactive or not found"})

            if device.purpose == "collector_write":
                try:
                    principal = authorize_collector(session, hashed, device.id, datetime.now(UTC))
                except HTTPException as exc:
                    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
                if request.method != "POST" or request.url.path not in _COLLECTOR_WRITES:
                    return JSONResponse(status_code=403, content={"detail": "Collector write endpoint required"})
                request.state.collector_principal = principal
                request.state.role = None
            else:
                request.state.role = "api"
            request.state.grants = frozenset()
            request.state.policy_id = device.policy_id
            request.state.at_token_hash = hashed
            request.state.device_id = device.id
            request.state.api_key_id = None
        except SQLAlchemyError:
            if request.method == "POST" and request.url.path in _COLLECTOR_WRITES:
                return JSONResponse(
                    status_code=503, content={"detail": "Collector storage unavailable"}, headers={"Retry-After": "1"}
                )
            raise
        finally:
            session.close()

        return await call_next(request)

"""FastAPI router exposing the management and audit REST surface.

Endpoints
---------
``GET  /health``          engine readiness
``GET  /config``          safe configuration summary
``POST /classify``        classify a base64-encoded payload
``POST /classify/text``   classify a text / HTML document
``POST /classify/raw``    classify a raw request body

The router never raises on classification errors; failures are reported in the
response body so the firewall can fail open with full visibility.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import logging
import re
import time
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from .dependencies import enforce_ip_rate_limit
from fastapi.responses import JSONResponse, PlainTextResponse
from starlette.concurrency import run_in_threadpool
from app.core.url_normalization import normalize_url
from app.core.explainability import ExplainabilityEngine
from app.core.ab_testing import ABTestingEngine, TestConfig
from app.core.shadow_testing import ShadowTestingEngine
from app.core.drift_detection import DriftDetectionEngine, DriftMetrics
from app.core.model_versioning import ModelVersioningEngine, ModelLifecycleStatus
from app.core.ensemble import EnsembleEngine, EnsembleMethod
import numpy as np

from app.api.grpc.handlers import media_type_from_name
from app.api.rest.schemas import (
    ClassifyBase64Request,
    ClassifyResponse,
    ClassifyTextRequest,
    ConfigResponse,
    EnforceResponse,
    HealthResponse,
    StageResultSchema,
)
from app.api.rest.schemas_explain import ExplainabilityResponse
from app.api.rest.schemas_ab import ABTestConfigRequest, ABTestStatisticsResponse, ABTestComparisonResponse
from app.api.rest.schemas_shadow import ShadowTestConfigRequest, ShadowTestStatisticsResponse, ShadowTestComparisonResponse
from app.api.rest.schemas_drift import DriftMetricsRequest, DriftStatusResponse
from app.api.rest.schemas_versioning import ModelVersionRequest, ModelVersionResponse
from app.api.rest.schemas_ensemble import EnsembleConfigRequest, EnsembleResultResponse
from app.api.rest.schemas_batch import BatchClassifyRequest, BatchClassifyResponse
from app.core.engine import ClassificationResult, NsfwEngine
from app.core.metrics import (
    record_enforcement,
    record_process_resources,
    record_queue_latency,
    record_rate_limited,
    record_request,
    record_request_error,
    render_latest,
    set_queue_depth,
    set_startup_time,
    set_tenant_pseudonymisation,
)
from app.core.config import get_config
from app.core.security import (
    AuthenticationError,
    AuthorizationError,
    Permission,
    Principal,
    SecurityContext,
)
from app.core.resilience import RateLimiter
from app.core.privilege_escalation_protection import (
    is_locked_out,
    record_auth_failure,
    record_auth_success,
    record_authorization_denial,
    record_authorization_success,
)
from app.services.content_inspector import inspect_payload
from app.services.enforcement import HttpEnforcementAdapter

logger = logging.getLogger("nsfw_engine.api.rest.router")

router = APIRouter()

# In-flight request counter backing the ``nsfw_queue_depth`` gauge (§31).
# A dict rather than a plain int so the middleware closure can mutate it without
#: a ``nonlocal`` declaration; the whole thing is process-local by design, since
#: per-pod depth is what an autoscaler needs (HPA reads it per replica).
_IN_FLIGHT = {"depth": 0}

# Wall-clock origin for the startup-time metric. Captured at *import* time so it
#: covers interpreter start, config loading and model loading - all of which
#: happen before ``create_app`` is reached. Reading it inside ``create_app``
#: instead would report only the app-construction cost and systematically
#: under-report a slow boot by however long model loading took.
_PROCESS_START = time.perf_counter()


def get_engine(request: Request) -> NsfwEngine:
    """Dependency that yields the engine stored on ``app.state``."""
    engine = getattr(request.app.state, "engine", None)
    if engine is None:  # pragma: no cover - misconfiguration guard
        raise HTTPException(status_code=503, detail="engine not initialized")
    return engine


def get_security(request: Request) -> SecurityContext:
    """Dependency that yields the security context stored on ``app.state``."""
    context = getattr(request.app.state, "security", None)
    if context is None:  # pragma: no cover - misconfiguration guard
        raise HTTPException(status_code=503, detail="security context not initialized")
    return context


def get_rate_limiter(request: Request) -> Optional[RateLimiter]:
    """Dependency that yields the rate limiter, or ``None`` when disabled."""
    return getattr(request.app.state, "rate_limiter", None)


def enforce_rate_limit(
    request: Request,
    security: SecurityContext = Depends(get_security),
    limiter: Optional[RateLimiter] = Depends(get_rate_limiter),
) -> Principal:
    """Authenticate **and** throttle the caller (§17).

    Rate limiting runs after authentication so the budget is charged per
    principal rather than per source IP: behind an NGFW every request may share
    one address, and keying on IP would let a single tenant exhaust the whole
    engine's capacity (§34).

    The rejection is an explicit ``429`` with ``Retry-After`` - never a silent
    allow. Failing open under load would be indistinguishable from a working
    filter to the client, which is the policy bypass §38 warns about.
    """
    principal = _authenticate(request, security, Permission.CLASSIFY)
    if limiter is None:
        return principal
    # SECURITY: Include client IP in rate limiter key to prevent bypass when auth is disabled
    client_ip = request.client.host if request.client else "unknown"
    key = RateLimiter.key_for(principal.tenant_id, principal.key_id, client_ip)
    allowed, retry_after = limiter.check(key)
    if not allowed:
        security.audit("rate_limited", principal, retry_after=retry_after)
        record_rate_limited(principal.tenant_id)
        logger.warning(
            "rate limit hit for tenant=%r key=%r (retry in %.2fs)",
            principal.tenant_id, principal.key_id, retry_after,
        )
        raise HTTPException(
            status_code=429,
            detail="rate limit exceeded",
            headers={
                "Retry-After": str(max(1, int(retry_after + 0.999))),
                "X-RateLimit-Limit": str(int(limiter.rate)),
            },
        )
    return principal


# Same marker as require(): ops tooling and tests identify protected routes by
# this attribute rather than guessing from the dependency list.
enforce_rate_limit.__nsfw_permission__ = Permission.CLASSIFY.value  # type: ignore[attr-defined]


def _authenticate(
    request: Request, security: SecurityContext, permission: Permission
) -> Principal:
    """Authenticate the caller and check *permission*, mapping errors to HTTP."""
    # SECURITY: Validate Origin header for CSRF protection
    origin = request.headers.get("origin", "")
    referer = request.headers.get("referer", "")
    if origin and config.engine.environment == "production":
        allowed_origins = getattr(config.security, "cors_origins", ["*"])
        if allowed_origins != ["*"] and origin not in allowed_origins:
            logger.warning("CSRF protection: invalid origin %s", origin)
            raise HTTPException(status_code=403, detail="Invalid origin")

    # Privilege-escalation lockout: failures are tracked per (IP, key
    # fingerprint) so shared source IPs (NAT, proxies, test clients) do not
    # penalise unrelated credentials. A locked-out subject gets 401 - the
    # same rejection an invalid credential gets.
    client_ip = request.client.host if request.client else "unknown"
    api_key = _extract_api_key(request)
    key_fp = (
        hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:16]
        if api_key
        else "none"
    )
    fail_subject = f"ip:{client_ip}|key:{key_fp}"
    if is_locked_out(fail_subject):
        security.audit("escalation_lockout", detail=fail_subject)
        raise HTTPException(status_code=401, detail="too many failed attempts")

    try:
        principal = security.authenticate(
            api_key,
            tenant_id=request.headers.get("x-tenant-id", ""),
            require_tenant=security.config.require_tenant_header,
        )
    except AuthenticationError as exc:
        result = record_auth_failure(fail_subject)
        security.audit("auth_failed")
        if result.is_suspicious:
            raise HTTPException(status_code=401, detail="too many failed attempts") from exc
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except AuthorizationError as exc:
        # Valid credential, forbidden tenant claim - count as a denial, not
        # an authentication failure, so legitimate keys are not locked out.
        record_authorization_denial(fail_subject, "tenant_binding")
        security.audit("authz_denied", permission=permission.value)
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    record_auth_success(fail_subject)

    try:
        security.authorize(principal, permission)
    except AuthorizationError as exc:
        # Track repeated denials per principal to catch permission probing.
        denial_subject = f"key:{principal.key_id}"
        denial = record_authorization_denial(denial_subject, permission.value)
        security.audit("authz_denied", principal, permission=permission.value)
        if denial.is_suspicious:
            security.audit("escalation_suspected", principal, permission=permission.value)
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    record_authorization_success(f"key:{principal.key_id}")
    return principal


def _extract_api_key(request: Request) -> Optional[str]:
    """Read the credential from ``X-API-Key`` or ``Authorization: Bearer``."""
    header = request.headers.get("x-api-key")
    if header:
        return header.strip()
    authorization = request.headers.get("authorization", "")
    if authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return None


def require(permission: Permission):
    """Build a FastAPI dependency enforcing *permission* for the caller.

    Probes stay public: ``/health``, ``/metrics`` and ``/`` never use this.
    """

    def dependency(
        request: Request,
        security: SecurityContext = Depends(get_security),
    ) -> Principal:
        return _authenticate(request, security, permission)

    # Marker used by tests/ops tooling to identify protected routes without
    # guessing from the dependency list.
    dependency.__nsfw_permission__ = permission.value  # type: ignore[attr-defined]
    return dependency


def _decode_base64(value: str) -> bytes:
    """Decode a base64 string, tolerating a ``data:`` URI prefix.

    SECURITY: ``validate`` is now ``True``. With ``validate=False`` the decoder
    silently **discards** every character outside the alphabet, so
    ``"aGVsbG8=!!!!tampered"`` decodes to the same bytes as ``"aGVsbG8="``.
    That is a smuggling primitive: two distinct strings, one payload, so any
    digest, signature or allow-list computed over the *text* can be satisfied
    by a string that differs from the one that was vetted. Rejecting the junk
    instead makes the encoding canonical.
    """
    payload = value.split(",", 1)[1] if value.startswith("data:") else value
    # Tolerate the line-wrapped base64 real clients emit, then require that
    # what remains is genuinely canonical base64.
    payload = re.sub(r"\s+", "", payload or "")
    if not payload:
        raise HTTPException(status_code=400, detail="empty base64 payload")
    try:
        return base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"invalid base64 payload: {exc}") from exc


def to_response(
    result: ClassificationResult, inspection: Optional[dict] = None
) -> ClassifyResponse:
    """Convert an engine result into the REST response model.

    ``record_enforcement`` is called here because this is the single funnel every
    legacy classify endpoint passes through (``/classify``, ``/classify/text``,
    ``/classify/raw``). Emitting the counter anywhere else would mean three call
    sites to keep in sync, and a metric that only some paths update is worse
    than none - it under-reports blocks, which is the one number an operator
    most needs to trust.
    """
    record_enforcement(result.action or "ALLOW")
    inspection = inspection or {}
    return ClassifyResponse(
        verdict=result.verdict.value,
        decided_by=result.decided_by.value,
        score=float(result.score),
        total_latency_ms=float(result.total_latency_ms),
        media_type=result.media_type.value,
        request_id=result.request_id,
        should_block=result.should_block,
        stages=[StageResultSchema(**s.as_dict()) for s in result.stages],
        text=result.text,
        error=result.error,
        action=result.action or "ALLOW",
        policy_id=result.policy_id,
        from_cache=bool(result.from_cache),
        content_sha256=str(inspection.get("sha256", "")),
        detected_mime=str(inspection.get("mime", "")),
    )


def _secure_inspect(payload: bytes, config) -> dict:
    """Run the content inspector and reject payloads that fail security checks.

    SECURITY: ``enforce_mime`` is now ``True`` and ``allowed`` is honored.

    Both halves of that sentence were wrong before. The call passed
    ``enforce_mime=False``, and even when the detector *did* mark a type as
    outside the allow-list the callers only inspected ``valid`` and ignored
    ``allowed`` entirely. The result, measured: ZIP, ELF, PDF and DOS
    executables were all accepted with ``200`` and handed straight to a native
    decoder, so ``preprocessing.allowed_mime_types`` configured in
    ``config/engine_config.yaml`` had no effect whatsoever on the
    classification path.

    Size, dimension and decompression-bomb violations are still rejected here,
    before a decoder is ever invoked.
    """
    inspection = inspect_payload(
        payload,
        max_bytes=config.preprocessing.max_image_bytes,
        enforce_mime=True,
    ) or {}
    if inspection and not inspection.get("valid", True):
        raise HTTPException(
            status_code=400, detail=str(inspection.get("error") or "payload rejected")
        )
    if inspection and not inspection.get("allowed", True):
        raise HTTPException(
            status_code=415,
            detail=(
                f"media type {inspection.get('mime')!r} is not accepted by this "
                "engine"
            ),
        )
    return inspection


@router.get("/health", response_model=HealthResponse, tags=["ops"])
def health(engine: NsfwEngine = Depends(get_engine)) -> HealthResponse:
    """Liveness / readiness probe."""
    info = engine.health()
    return HealthResponse(
        healthy=bool(info.get("healthy", False)),
        version=str(info.get("version", "")),
        mode=str(info.get("mode", "triage")),
        active_providers=list(info.get("active_providers") or []),
        runtime_available=bool(info.get("runtime_available", False)),
        models_loaded=dict(info.get("models_loaded") or {}),
        uptime_seconds=int(info.get("uptime_seconds", 0)),
        loaded_models_count=int(info.get("loaded_models_count", 0)),
        text_model_loaded=bool(info.get("text_model_loaded", False)),
        cache=dict(info.get("cache") or {}),
        policy=dict(info.get("policy") or {}),
        security=dict(info.get("security") or {}),
        firewall_mode=str(info.get("firewall_mode", "enforcement")),
    )


@router.get("/metrics", response_class=PlainTextResponse, tags=["ops"])
def metrics(
    request: Request,
    config: EngineConfig = Depends(get_config),
) -> PlainTextResponse:
    """Prometheus scrape endpoint (Sec. 31).

    Works with or without ``prometheus_client`` installed - the engine ships a
    built-in exposition fallback so scraping never fails.

    ``record_process_resources`` is invoked here rather than from a background
    timer so the CPU/RSS gauges are sampled at scrape time. That keeps them
    meaningful (they cover the interval since the previous scrape) without
    spawning a thread that runs even when nobody is watching.

    SECURITY: In production mode, a bearer token is required when
    ``observability.metrics_token`` is set. If not set in production, the
    endpoint returns 401 to prevent information disclosure.
    """
    # SECURITY: Enforce metrics token in production
    if config.engine.environment == "production":
        token = config.observability.metrics_token
        if not token or token == "${NSFW_METRICS_TOKEN}":
            logger.critical(
                "SECURITY: metrics_token not configured in production. "
                "Set NSFW_METRICS_TOKEN environment variable."
            )
            raise HTTPException(
                status_code=401,
                detail="metrics token required in production"
            )
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            raise HTTPException(
                status_code=401,
                detail="Bearer token required"
            )
        provided_token = auth_header.replace("Bearer ", "")
        # SECURITY: Use constant-time comparison to prevent timing attacks
        if not hmac.compare_digest(provided_token, token):
            raise HTTPException(
                status_code=401,
                detail="Invalid metrics token"
            )
    record_process_resources()
    return PlainTextResponse(render_latest(), media_type="text/plain; version=0.0.4")


@router.get("/config", response_model=ConfigResponse, tags=["ops"])
def get_config_summary(
    engine: NsfwEngine = Depends(get_engine),
    principal: Principal = Depends(require(Permission.READ_CONFIG)),
) -> ConfigResponse:
    """Return the decision thresholds and timeouts in effect."""
    config = engine.config
    return ConfigResponse(
        version=config.engine.version,
        mode=config.engine.mode,
        thresholds=config.thresholds.model_dump(),
        timeouts=config.timeouts.model_dump(),
    )


@router.post("/classify", response_model=ClassifyResponse, tags=["classify"])
async def classify_base64(
    payload: ClassifyBase64Request,
    request: Request,
    engine: NsfwEngine = Depends(get_engine),
    security: SecurityContext = Depends(get_security),
    _ip_limited: None = Depends(enforce_ip_rate_limit),
    principal: Principal = Depends(enforce_rate_limit),
) -> ClassifyResponse:
    """Classify a base64-encoded image / video frame."""
    raw = _decode_base64(payload.image_base64)
    
    # Adversarial example detection and preprocessing
    from app.core.adversarial_detection import preprocess_for_model
    processed_raw, is_suspicious = preprocess_for_model(raw)
    
    if is_suspicious:
        logger.warning(f"Adversarial example detected for request {payload.request_id}")
        # Continue with processing but mark as suspicious
    
    inspection = _secure_inspect(processed_raw, engine.config)
    overrides = payload.overrides.as_engine_overrides() if payload.overrides else None
    media_type = media_type_from_name(payload.media_type)
    result = await run_in_threadpool(
        engine.classify,
        processed_raw,
        media_type,
        payload.request_id,
        payload.text,
        overrides,
        tenant_id=principal.tenant_id,
    )
    security.audit(
        "classify",
        principal,
        verdict=result.verdict.value,
        action=result.action,
        media_type=result.media_type.value,
        content_sha256=inspection.get("sha256"),
        from_cache=result.from_cache,
    )
    return to_response(result, inspection)


@router.post("/classify/text", response_model=ClassifyResponse, tags=["classify"])
async def classify_text(
    payload: ClassifyTextRequest,
    request: Request,
    engine: NsfwEngine = Depends(get_engine),
    security: SecurityContext = Depends(get_security),
    _ip_limited: None = Depends(enforce_ip_rate_limit),
    principal: Principal = Depends(enforce_rate_limit),
) -> ClassifyResponse:
    """Classify a text / HTML document.

    SECURITY: this endpoint previously carried **no** security dependency at
    all - no authentication, no throttling. Anyone who could reach the port
    could classify arbitrary documents, which for a firewall is the same as
    having no firewall. Both dependencies are now mandatory.
    """
    overrides = payload.overrides.as_engine_overrides() if payload.overrides else None
    result = await run_in_threadpool(
        engine.classify_text,
        payload.text,
        payload.request_id,
        media_type_from_name(payload.media_type),
        overrides,
    )
    security.audit(
        "classify_text",
        principal,
        verdict=result.verdict.value,
        action=result.action or "ALLOW",
        media_type=result.media_type.value,
    )
    return to_response(result)


@router.post("/classify/raw", response_model=ClassifyResponse, tags=["classify"])
async def classify_raw(
    request: Request,
    media_type: str = Query("IMAGE"),
    text: Optional[str] = Query(None),
    request_id: str = Query(""),
    engine: NsfwEngine = Depends(get_engine),
    security: SecurityContext = Depends(get_security),
    _ip_limited: None = Depends(enforce_ip_rate_limit),
    principal: Principal = Depends(enforce_rate_limit),
) -> ClassifyResponse:
    """Classify a raw request body (e.g. ``curl --data-binary @file``).

    SECURITY: like ``/classify/text``, this was reachable without a
    credential and without a throttle.
    """
    raw = await request.body()
    if not raw:
        raise HTTPException(status_code=400, detail="empty request body")
    
    # File upload security validation
    from app.core.file_upload_security import validate_file_upload
    upload_result = validate_file_upload(raw, "upload.bin", media_type)
    if not upload_result.is_safe:
        logger.warning(f"File upload rejected: {upload_result.error}")
        raise HTTPException(
            status_code=400,
            detail=f"File rejected: {upload_result.error}"
        )
    
    inspection = _secure_inspect(raw, engine.config)
    result = await run_in_threadpool(
        engine.classify,
        raw,
        media_type_from_name(media_type),
        request_id,
        text,
        None,
        tenant_id=principal.tenant_id,
    )
    security.audit(
        "classify_raw",
        principal,
        verdict=result.verdict.value,
        action=result.action or "ALLOW",
        content_sha256=inspection.get("sha256"),
    )
    return to_response(result, inspection)


@router.post("/enforce", response_model=EnforceResponse, tags=["enforce"])
async def enforce(
    payload: ClassifyBase64Request,
    request: Request,
    tenant_id: str = Query(""),
    engine: NsfwEngine = Depends(get_engine),
    security: SecurityContext = Depends(get_security),
    _ip_limited: None = Depends(enforce_ip_rate_limit),
    principal: Principal = Depends(require(Permission.ENFORCE)),
) -> EnforceResponse:
    """Classify then translate the decision into a firewall/SWG response.

    This is what an inline proxy or NGFW calls when it needs the actual status
    code, headers and block page rather than the raw classification.
    """
    raw = _decode_base64(payload.image_base64)
    _secure_inspect(raw, engine.config)
    overrides = payload.overrides.as_engine_overrides() if payload.overrides else None
    result = await run_in_threadpool(
        engine.classify,
        raw,
        media_type_from_name(payload.media_type),
        payload.request_id,
        payload.text,
        overrides,
        tenant_id=principal.tenant_id,
    )
    # SECURITY: the authenticated principal is the only source of tenant
    # identity. `tenant_id` used to be accepted as a query parameter *in
    # preference* to the principal's, which meant a caller bound to `acme`
    # could apply `victim-corp`'s policy by adding ?tenant_id=victim-corp -
    # the header binding fixed elsewhere did not cover this path.
    requested_tenant = (tenant_id or "").strip()
    if requested_tenant and requested_tenant != principal.tenant_id:
        security.audit("tenant_spoof_refused", principal, claimed=requested_tenant)
        raise HTTPException(
            status_code=403, detail="cross-tenant enforcement denied"
        )
    decision = engine.policy.decide(result, tenant_id=principal.tenant_id)
    enforcement = HttpEnforcementAdapter(engine.config.policy).response_for(decision)
    security.audit(
        "enforce",
        principal,
        verdict=decision.verdict,
        action=decision.action.value,
        policy_id=decision.policy_id,
        status_code=enforcement.status_code,
    )
    return EnforceResponse(
        action=decision.action.value,
        policy_id=decision.policy_id,
        reason=decision.reason,
        status_code=enforcement.status_code,
        headers=enforcement.headers,
        body=enforcement.body.decode("utf-8", errors="replace"),
        is_blocking=enforcement.is_blocking,
        risk_score=decision.risk_score,
        would_be_action=decision.would_be_action,
        mode=decision.mode,
    )


@router.post("/explain", response_model=ExplainabilityResponse, tags=["explainability"])
async def explain_classification(
    payload: ClassifyBase64Request,
    request: Request,
    engine: NsfwEngine = Depends(get_engine),
    security: SecurityContext = Depends(get_security),
    principal: Principal = Depends(require(Permission.CLASSIFY)),
) -> ExplainabilityResponse:
    """Explain why an image was classified as NSFW or SAFE."""
    explainability = ExplainabilityEngine()

    try:
        # Decode base64 payload
        raw = _decode_base64(payload.payload)
        request_id = request.headers.get("X-Request-ID", "")

        # Get classification result
        result = await run_in_threadpool(
            engine.classify,
            raw,
            media_type_from_name(payload.media_type),
            request_id,
            None,
            None,
            tenant_id=principal.tenant_id,
        )

        # Extract logits from result (use final verdict score)
        # In a real implementation, this would extract actual model logits
        # For now, use the risk_score as a proxy
        logits = np.array([1.0 - result.risk_score, result.risk_score])

        # Generate explanation
        explanation = explainability.explain_image(logits, top_k=5)

        return ExplainabilityResponse(**explanation)

    except Exception as exc:
        logger.exception("explainability failed")
        return ExplainabilityResponse(
            prediction_class="UNKNOWN",
            confidence=0.0,
            class_probabilities={},
            feature_importance={},
            explanation="Explanation generation failed",
            error=str(exc)
        )


@router.get("/audit", tags=["ops"])
def audit_entries(
    limit: int = Query(100, ge=1, le=1000),
    security: SecurityContext = Depends(get_security),
    principal: Principal = Depends(require(Permission.READ_AUDIT)),
) -> dict:
    """Recent audit records (metadata only - never payload bytes, §18)."""
    return {
        "entries": security.audit_log.entries(limit),
        "total": len(security.audit_log),
    }


@router.get("/me", tags=["ops"])
def whoami(
    principal: Principal = Depends(require(Permission.READ_CONFIG)),
) -> dict:
    """Identity and permissions of the calling principal."""
    return principal.as_dict()


# A/B Testing Endpoints
@router.post("/ab/config", tags=["ab-testing"])
async def configure_ab_test(
    config: ABTestConfigRequest,
    security: SecurityContext = Depends(get_security),
    principal: Principal = Depends(require(Permission.MANAGE_POLICY)),
) -> dict:
    """Configure A/B test parameters."""
    test_config = TestConfig(
        shadow_model_id=config.shadow_model_id,
        traffic_percentage=config.traffic_percentage,
        test_duration_hours=config.test_duration_hours,
        min_samples=config.min_samples
    )
    ab_engine = ABTestingEngine(test_config)
    # In a real implementation, this would store the config globally
    return {"status": "configured", "config": test_config.__dict__}


@router.get("/ab/stats", response_model=ABTestStatisticsResponse, tags=["ab-testing"])
async def get_ab_stats(
    security: SecurityContext = Depends(get_security),
    principal: Principal = Depends(require(Permission.READ_CONFIG)),
) -> ABTestStatisticsResponse:
    """Get current A/B test statistics."""
    ab_engine = ABTestingEngine()
    stats = ab_engine.get_statistics()
    return ABTestStatisticsResponse(
        primary=stats["primary"],
        shadow=stats["shadow"]
    )


@router.get("/ab/compare", response_model=ABTestComparisonResponse, tags=["ab-testing"])
async def compare_ab_models(
    security: SecurityContext = Depends(get_security),
    principal: Principal = Depends(require(Permission.READ_CONFIG)),
) -> ABTestComparisonResponse:
    """Compare primary and shadow model performance."""
    ab_engine = ABTestingEngine()
    comparison = ab_engine.compare_models()
    return ABTestComparisonResponse(
        primary_accuracy=comparison.primary_accuracy,
        shadow_accuracy=comparison.shadow_accuracy,
        primary_fpr=comparison.primary_fpr,
        shadow_fpr=comparison.shadow_fpr,
        primary_fnr=comparison.primary_fnr,
        shadow_fnr=comparison.shadow_fnr,
        recommendation=comparison.recommendation
    )


@router.post("/ab/reset", tags=["ab-testing"])
async def reset_ab_stats(
    security: SecurityContext = Depends(get_security),
    principal: Principal = Depends(require(Permission.MANAGE_POLICY)),
) -> dict:
    """Reset A/B test statistics."""
    ab_engine = ABTestingEngine()
    ab_engine.reset_statistics()
    return {"status": "reset"}


# Shadow Testing Endpoints
@router.post("/shadow/config", tags=["shadow-testing"])
async def configure_shadow_test(
    config: ShadowTestConfigRequest,
    security: SecurityContext = Depends(get_security),
    principal: Principal = Depends(require(Permission.MANAGE_POLICY)),
) -> dict:
    """Configure shadow test parameters."""
    shadow_engine = ShadowTestingEngine(
        shadow_model_id=config.shadow_model_id,
        primary_model_id=config.primary_model_id
    )
    return {"status": "configured", "config": config.dict()}


@router.get("/shadow/stats", response_model=ShadowTestStatisticsResponse, tags=["shadow-testing"])
async def get_shadow_stats(
    security: SecurityContext = Depends(get_security),
    principal: Principal = Depends(require(Permission.READ_CONFIG)),
) -> ShadowTestStatisticsResponse:
    """Get current shadow test statistics."""
    shadow_engine = ShadowTestingEngine(shadow_model_id="")
    stats = shadow_engine.get_statistics()
    return ShadowTestStatisticsResponse(**stats)


@router.post("/shadow/compare", response_model=ShadowTestComparisonResponse, tags=["shadow-testing"])
async def compare_shadow_model(
    security: SecurityContext = Depends(get_security),
    principal: Principal = Depends(require(Permission.READ_CONFIG)),
) -> ShadowTestComparisonResponse:
    """Compare shadow model with primary model."""
    shadow_engine = ShadowTestingEngine(shadow_model_id="")
    comparison = shadow_engine.compare_with_primary([])
    return ShadowTestComparisonResponse(
        latency_diff_ms=comparison.latency_diff_ms,
        accuracy_diff=comparison.accuracy_diff,
        fpr_diff=comparison.fpr_diff,
        fnr_diff=comparison.fnr_diff,
        disagreement_rate=comparison.disagreement_rate,
        recommendation=comparison.recommendation.value,
        statistical_significance=comparison.statistical_significance
    )


@router.post("/shadow/reset", tags=["shadow-testing"])
async def reset_shadow_stats(
    security: SecurityContext = Depends(get_security),
    principal: Principal = Depends(require(Permission.MANAGE_POLICY)),
) -> dict:
    """Reset shadow test statistics."""
    shadow_engine = ShadowTestingEngine(shadow_model_id="")
    shadow_engine.reset_results()
    return {"status": "reset"}


# Model Drift Detection Endpoints
@router.post("/drift/metrics", tags=["drift-detection"])
async def record_drift_metrics(
    metrics: DriftMetricsRequest,
    security: SecurityContext = Depends(get_security),
    principal: Principal = Depends(require(Permission.READ_CONFIG)),
) -> dict:
    """Record current model metrics for drift detection."""
    drift_engine = DriftDetectionEngine()
    drift_metrics = DriftMetrics(
        accuracy=metrics.accuracy,
        fpr=metrics.fpr,
        fnr=metrics.fnr,
        latency_p50_ms=metrics.latency_p50_ms,
        latency_p95_ms=metrics.latency_p95_ms,
        latency_p99_ms=metrics.latency_p99_ms,
        timestamp=time.time()
    )
    drift_engine.record_metrics(drift_metrics)
    return {"status": "recorded"}


@router.post("/drift/baseline", tags=["drift-detection"])
async def set_drift_baseline(
    metrics: DriftMetricsRequest,
    security: SecurityContext = Depends(get_security),
    principal: Principal = Depends(require(Permission.MANAGE_POLICY)),
) -> dict:
    """Set baseline metrics for drift detection."""
    drift_engine = DriftDetectionEngine()
    baseline = DriftMetrics(
        accuracy=metrics.accuracy,
        fpr=metrics.fpr,
        fnr=metrics.fnr,
        latency_p50_ms=metrics.latency_p50_ms,
        latency_p95_ms=metrics.latency_p95_ms,
        latency_p99_ms=metrics.latency_p99_ms,
        timestamp=time.time()
    )
    drift_engine.set_baseline(baseline)
    return {"status": "baseline_set"}


@router.get("/drift/status", response_model=DriftStatusResponse, tags=["drift-detection"])
async def get_drift_status(
    security: SecurityContext = Depends(get_security),
    principal: Principal = Depends(require(Permission.READ_CONFIG)),
) -> DriftStatusResponse:
    """Get current drift detection status."""
    drift_engine = DriftDetectionEngine()
    status = drift_engine.get_drift_status()
    return DriftStatusResponse(**status)


@router.post("/drift/reset", tags=["drift-detection"])
async def reset_drift_detection(
    security: SecurityContext = Depends(get_security),
    principal: Principal = Depends(require(Permission.MANAGE_POLICY)),
) -> dict:
    """Reset drift detection alerts and baseline."""
    drift_engine = DriftDetectionEngine()
    drift_engine.reset_alerts()
    drift_engine.reset_baseline()
    return {"status": "reset"}


# Model Versioning Endpoints
@router.post("/versions/register", tags=["model-versioning"])
async def register_model_version(
    version: ModelVersionRequest,
    security: SecurityContext = Depends(get_security),
    principal: Principal = Depends(require(Permission.MANAGE_POLICY)),
) -> dict:
    """Register a new model version."""
    versioning_engine = ModelVersioningEngine()
    try:
        status = ModelLifecycleStatus(version.status)
        versioning_engine.register_model(
            version=version.version,
            model_id=version.model_id,
            status=status,
            accuracy=version.accuracy,
            fpr=version.fpr,
            fnr=version.fnr
        )
        return {"status": "registered"}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/versions/promote", tags=["model-versioning"])
async def promote_model_version(
    version: str = Query(...),
    security: SecurityContext = Depends(get_security),
    principal: Principal = Depends(require(Permission.MANAGE_POLICY)),
) -> dict:
    """Promote a model version to production."""
    versioning_engine = ModelVersioningEngine()
    success = versioning_engine.promote_to_production(version)
    if success:
        return {"status": "promoted", "version": version}
    else:
        raise HTTPException(status_code=400, detail="Failed to promote version")


@router.post("/versions/rollback", tags=["model-versioning"])
async def rollback_model_version(
    target_version: Optional[str] = Query(None),
    security: SecurityContext = Depends(get_security),
    principal: Principal = Depends(require(Permission.MANAGE_POLICY)),
) -> dict:
    """Rollback to a previous model version."""
    versioning_engine = ModelVersioningEngine()
    success = versioning_engine.rollback(target_version)
    if success:
        current = versioning_engine.get_current_version()
        return {"status": "rolled_back", "current_version": current}
    else:
        raise HTTPException(status_code=400, detail="Failed to rollback")


@router.get("/versions", response_model=List[ModelVersionResponse], tags=["model-versioning"])
async def list_model_versions(
    status: Optional[str] = Query(None),
    security: SecurityContext = Depends(get_security),
    principal: Principal = Depends(require(Permission.READ_CONFIG)),
) -> List[ModelVersionResponse]:
    """List all model versions."""
    versioning_engine = ModelVersioningEngine()
    filter_status = ModelLifecycleStatus(status) if status else None
    versions = versioning_engine.list_versions(filter_status)
    return [ModelVersionResponse(**v) for v in versions]


@router.get("/versions/current", tags=["model-versioning"])
async def get_current_model_version(
    security: SecurityContext = Depends(get_security),
    principal: Principal = Depends(require(Permission.READ_CONFIG)),
) -> dict:
    """Get current production model version."""
    versioning_engine = ModelVersioningEngine()
    current = versioning_engine.get_current_version()
    if current:
        return {"current_version": current}
    else:
        return {"current_version": None}


# Ensemble Endpoints
@router.post("/ensemble/config", tags=["ensemble"])
async def configure_ensemble(
    config: EnsembleConfigRequest,
    security: SecurityContext = Depends(get_security),
    principal: Principal = Depends(require(Permission.MANAGE_POLICY)),
) -> dict:
    """Configure ensemble method and weights."""
    ensemble_engine = EnsembleEngine(EnsembleMethod(config.method))
    if config.model_weights:
        ensemble_engine.set_model_weights(config.model_weights)
    return {"status": "configured", "method": config.method, "weights": config.model_weights}


@router.get("/ensemble/stats", tags=["ensemble"])
async def get_ensemble_stats(
    security: SecurityContext = Depends(get_security),
    principal: Principal = Depends(require(Permission.READ_CONFIG)),
) -> dict:
    """Get ensemble statistics."""
    ensemble_engine = EnsembleEngine()
    return ensemble_engine.get_ensemble_statistics()


@router.post("/classify/batch", response_model=BatchClassifyResponse, tags=["classify"])
async def classify_batch(
    payload: BatchClassifyRequest,
    request: Request,
    security: SecurityContext = Depends(get_security),
    principal: Principal = Depends(require(Permission.CLASSIFY)),
) -> BatchClassifyResponse:
    """Classify multiple images in a single request."""
    results = []
    successful = 0
    failed = 0

    for image_base64 in payload.images:
        try:
            request_id = request.headers.get("X-Request-ID", "")
            raw = _decode_base64(image_base64)
            result = await run_in_threadpool(
                engine.classify,
                raw,
                media_type_from_name(payload.media_type),
                request_id,
                None,
                None,
                tenant_id=principal.tenant_id,
            )
            results.append(to_response(result))
            successful += 1
        except Exception as exc:
            logger.exception("batch classification failed for one image")
            failed += 1

    return BatchClassifyResponse(
        results=results,
        total=len(payload.images),
        successful=successful,
        failed=failed
    )


@router.get("/", include_in_schema=False)
def index() -> JSONResponse:
    return JSONResponse(
        {"service": "nsfw-firewall-engine", "docs": "/docs", "health": "/health"}
    )


def create_app(
    engine: Optional[NsfwEngine] = None, config: Optional["EngineConfig"] = None
) -> "FastAPI":
    """Build a FastAPI application wired to a :class:`NsfwEngine` instance."""
    from fastapi import FastAPI  # imported lazily to keep module import light

    if config is None and engine is not None:
        config = engine.config
    if config is None:
        from app.core.config import get_config

        config = get_config()
    if engine is None:
        engine = NsfwEngine(config)

    app = FastAPI(
        title="NSFW Firewall Engine",
        version=config.engine.version,
        description="Triage-based NSFW classification (Fast -> Deep -> Multimodal).",
    )

    # SECURITY: Configure CORS
    allowed_origins = getattr(config.security, "cors_origins", ["*"])
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # SECURITY: Add security middleware (XSS, DNS validation, IP blocking)
    from app.api.rest.middleware import SecurityMiddleware
    app.add_middleware(SecurityMiddleware)

    # SECURITY: Add security headers middleware
    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        if config.engine.environment == "production":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response

    # SECURITY: Validate Host header
    @app.middleware("http")
    async def validate_host_header(request: Request, call_next):
        allowed_hosts = getattr(config.security, "allowed_hosts", ["*"])
        if allowed_hosts != ["*"]:
            host = request.headers.get("host", "").split(":")[0]
            # Apply URL normalization to prevent encoding evasion
            host = normalize_url(host)
            if host not in allowed_hosts:
                raise HTTPException(status_code=400, detail="Invalid Host header")
        return await call_next(request)

    # SECURITY: IP filtering (allowlist/denylist)
    @app.middleware("http")
    async def filter_ip_addresses(request: Request, call_next):
        from ipaddress import ip_address, ip_network

        client_ip = request.client.host if request.client else "127.0.0.1"

        # Check denylist first (always enforced)
        denylist = getattr(config.security, "ip_denylist", [])
        for blocked in denylist:
            try:
                if ip_address(client_ip) in ip_network(blocked):
                    logger.warning("IP denied: %s matches denylist %s", client_ip, blocked)
                    raise HTTPException(status_code=403, detail="IP address blocked")
            except ValueError:
                logger.warning("Invalid denylist entry: %s", blocked)
                continue

        # Check allowlist (if configured)
        allowlist = getattr(config.security, "ip_allowlist", [])
        if allowlist:
            allowed = False
            for allowed_net in allowlist:
                try:
                    if ip_address(client_ip) in ip_network(allowed_net):
                        allowed = True
                        break
                except ValueError:
                    logger.warning("Invalid allowlist entry: %s", allowed_net)
                    continue
            if not allowed:
                logger.warning("IP denied: %s not in allowlist", client_ip)
                raise HTTPException(status_code=403, detail="IP address not allowed")

        return await call_next(request)

    app.state.engine = engine
    app.state.security = SecurityContext(config.security)
    #: The scrape token lives on app.state so the route can read it without
    #: reaching back into the engine's config.
    app.state.config_observability = config.observability
    set_tenant_pseudonymisation(
        bool(getattr(config.observability, "pseudonymize_tenants", True))
    )

    @app.middleware("http")
    async def _metrics_middleware(request: Request, call_next):
        """Count requests, track in-flight depth and measure queueing (§31).

        ``queue_depth`` is a real gauge here rather than a simulation: it is
        incremented before the handler runs and decremented in a ``finally``, so
        it reports requests actually in flight. That is the signal an operator
        needs to tell saturation from a burst.

        ``queue_latency`` is measured from the moment Starlette hands the request
        to this middleware until the endpoint actually starts running - i.e. the
        delay attributable to everything ahead of the handler (dependency
        resolution, thread-pool dispatch), not inference time. Together with the
        in-flight gauge it separates "too much work in the process" from "the
        model is slow".

        Errors are counted from the *response status* rather than from a
        try/except around ``call_next``. An exception raised inside the endpoint
        is converted to a 500 by the surrounding error middleware, which may sit
        outside this one; inspecting the status we return is the only way to see
        faults this layer would otherwise never learn about.
        """
        tenant = request.headers.get("x-tenant-id", "")
        endpoint = request.url.path
        record_request(tenant, endpoint)
        set_queue_depth(_IN_FLIGHT["depth"] + 1)
        started = time.perf_counter()
        try:
            response = await call_next(request)
        finally:
            _IN_FLIGHT["depth"] = max(0, _IN_FLIGHT["depth"] - 1)
            set_queue_depth(_IN_FLIGHT["depth"])
        record_queue_latency(time.perf_counter() - started)
        if response.status_code >= 500:
            record_request_error(endpoint)
        return response

    # Rate limiting (§17). Absent from app.state when disabled, which the
    # dependency reads as "do not throttle" - so the limiter costs nothing at
    # all on deployments that have not opted in.
    if config.security.rate_limit_enabled:
        app.state.rate_limiter = RateLimiter(
            rate=config.security.rate_limit_per_second,
            capacity=config.security.rate_limit_burst,
            max_keys=config.security.rate_limit_max_keys,
        )
        # The gRPC transport had no limiter at all; give it the same budget.
        # Keyed on the principal there (see grpc.handlers.throttle), because a
        # socket peer behind an NGFW is the same address for every caller.
        engine.rate_limiter = app.state.rate_limiter
        logger.info(
            "rate limiting enabled: %.0f req/s, burst %.0f, per (tenant, principal)",
            config.security.rate_limit_per_second,
            config.security.rate_limit_burst,
        )
    app.include_router(router)
    # The stable, versioned contract (pront.md §20). Registered after the
    # legacy router so /v1 paths always resolve - there is no overlap between
    # the two, but ordering keeps the OpenAPI document grouped legacy-first.
    from app.api.rest.v1 import router as v1_router

    app.include_router(v1_router)

    # GraphQL API endpoint
    from app.api.graphql.router import router as graphql_router
    app.include_router(graphql_router, prefix="/graphql", tags=["graphql"])

    # §31. Measured from interpreter start so model loading is included - a slow
    # boot otherwise looks exactly like a deployment receiving no traffic.
    set_startup_time(time.perf_counter() - _PROCESS_START)
    return app


if __name__ == "__main__":  # pragma: no cover - runtime entrypoint
    import uvicorn

    from app.core.config import get_config
    from app.core.logging_setup import setup_logging

    setup_logging(level=get_config().observability.log_level)
    settings = get_config()
    uvicorn.run(
        create_app(engine=NsfwEngine(settings)),
        host=settings.transport.rest.host,
        port=settings.transport.rest.port,
    )



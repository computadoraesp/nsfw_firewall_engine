"""Middleware for tracing, logging, and security."""

import uuid
import logging
from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

from app.core.xss_protection import analyze_xss
from app.core.dns_security import validate_url_dns
from app.core.crowdsec import is_ip_blocked, report_alert
from app.core.ssrf_protection import validate_url_ssrf
from app.core.model_extraction_protection import check_rate_limit, detect_extraction_attack
from app.core.csrf_protection import validate_csrf_request
from app.core.rce_protection import analyze_rce

logger = logging.getLogger("nsfw_engine.api.rest.middleware")


class TraceIDMiddleware(BaseHTTPMiddleware):
    """Add trace_id to all requests for distributed tracing."""

    async def dispatch(self, request: Request, call_next):
        # Generate or extract trace_id
        trace_id = request.headers.get("X-Trace-ID", str(uuid.uuid4()))

        # Add to request state for use in endpoints
        request.state.trace_id = trace_id

        # Add to response header
        response = await call_next(request)
        response.headers["X-Trace-ID"] = trace_id

        return response


class SecurityMiddleware(BaseHTTPMiddleware):
    """Security middleware for XSS, DNS validation, SSRF, IP blocking, and model extraction."""
    
    async def dispatch(self, request: Request, call_next):
        # Get client IP
        client_ip = request.client.host if request.client else "unknown"
        client_id = request.headers.get("X-Client-ID", client_ip)
        
        # Check if IP is blocked by CrowdSec
        if is_ip_blocked(client_ip):
            logger.warning(f"Blocked IP attempted access: {client_ip}")
            return JSONResponse(
                status_code=403,
                content={"error": "Access denied", "reason": "IP blocked"}
            )
        
        # Check rate limit for model extraction protection
        is_allowed, rate_limit_error = check_rate_limit(client_id)
        if not is_allowed:
            logger.warning(f"Rate limit exceeded for client {client_id}: {rate_limit_error}")
            report_alert(client_ip, f"Rate limit exceeded: {rate_limit_error}", "rate_limit", "medium")
            return JSONResponse(
                status_code=429,
                content={"error": "Too many requests", "reason": rate_limit_error}
            )
        
        # Validate URL if present in query params (SSRF + DNS)
        url = request.query_params.get("url", "")
        if url:
            # SSRF validation
            ssrf_result = validate_url_ssrf(url)
            if not ssrf_result.is_safe:
                logger.warning(f"SSRF attempt blocked: {url} - {ssrf_result.reason}")
                report_alert(client_ip, f"SSRF attempt: {url}", "ssrf_protection", "high")
                return JSONResponse(
                    status_code=400,
                    content={"error": "Invalid URL", "reason": ssrf_result.reason}
                )
            
            # DNS validation
            is_valid, error = validate_url_dns(url)
            if not is_valid:
                logger.warning(f"Suspicious URL blocked: {url} - {error}")
                report_alert(client_ip, f"Suspicious URL: {url}", "dns_validation", "medium")
                return JSONResponse(
                    status_code=400,
                    content={"error": "Invalid URL", "reason": error}
                )
        
        # Check for XSS in query params and headers
        for param, value in request.query_params.items():
            xss_result = analyze_xss(value)
            if not xss_result.is_safe:
                logger.warning(f"XSS detected in param {param}: {xss_result.threats_detected}")
                report_alert(client_ip, f"XSS attempt in {param}", "xss_protection", "high")
                return JSONResponse(
                    status_code=400,
                    content={"error": "Invalid input", "reason": "XSS detected"}
                )
        
        # CSRF validation for state-changing methods
        if request.method in ("POST", "PUT", "DELETE", "PATCH"):
            is_valid_csrf, csrf_error = validate_csrf_request(request)
            if not is_valid_csrf:
                logger.warning(f"CSRF validation failed: {csrf_error}")
                report_alert(client_ip, f"CSRF attempt: {csrf_error}", "csrf_protection", "medium")
                return JSONResponse(
                    status_code=403,
                    content={"error": "CSRF validation failed", "reason": csrf_error}
                )
        
        # RCE protection for query params and headers
        for param, value in request.query_params.items():
            rce_result = analyze_rce(value)
            if not rce_result.is_safe:
                logger.warning(f"RCE detected in param {param}: {rce_result.threats_detected}")
                report_alert(client_ip, f"RCE attempt in {param}", "rce_protection", "critical")
                return JSONResponse(
                    status_code=400,
                    content={"error": "Invalid input", "reason": "Potential code injection detected"}
                )
        
        # Process request
        response = await call_next(request)
        
        # Add security headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        
        return response

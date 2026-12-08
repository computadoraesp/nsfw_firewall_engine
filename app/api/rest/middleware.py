"""Middleware for tracing, logging, and security."""

import uuid
import logging
from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

from app.core.xss_protection import analyze_xss
from app.core.dns_security import validate_url_dns
from app.core.crowdsec import is_ip_blocked, report_alert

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
    """Security middleware for XSS, DNS validation, and IP blocking."""
    
    async def dispatch(self, request: Request, call_next):
        # Get client IP
        client_ip = request.client.host if request.client else "unknown"
        
        # Check if IP is blocked by CrowdSec
        if is_ip_blocked(client_ip):
            logger.warning(f"Blocked IP attempted access: {client_ip}")
            return JSONResponse(
                status_code=403,
                content={"error": "Access denied", "reason": "IP blocked"}
            )
        
        # Validate URL if present in query params
        url = request.query_params.get("url", "")
        if url:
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
        
        # Process request
        response = await call_next(request)
        
        # Add security headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        
        return response

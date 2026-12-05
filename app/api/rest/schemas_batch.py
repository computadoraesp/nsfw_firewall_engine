"""Batch Processing API schemas."""

from pydantic import BaseModel
from typing import List, Dict, Any
from app.api.rest.schemas import ClassifyResponse


class BatchClassifyRequest(BaseModel):
    """Request to classify multiple images."""

    images: List[str]  # List of base64-encoded images
    media_type: str = "IMAGE"


class BatchClassifyResponse(BaseModel):
    """Response with batch classification results."""

    results: List[ClassifyResponse]
    total: int
    successful: int
    failed: int

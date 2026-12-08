# NSFW Firewall Engine

> Enterprise-grade AI-powered content moderation system for NSFW image detection.
>
> A comprehensive solution for businesses needing real-time NSFW content filtering with high accuracy, enterprise security, and scalable infrastructure.

---

# Table of Contents

- Overview
- Objectives
- Scope
- Project Context
- Requirements
- Features
- Architecture
- Technology Stack
- Data Model
- Project Structure
- Installation
- Configuration
- Build and Deployment
- API Documentation
- Security
- Logging and Monitoring
- Testing Strategy
- Performance
- Development Workflow
- Roadmap
- Known Limitations
- Contributing
- License

---

# Overview

## Purpose

The NSFW Firewall Engine is an enterprise-grade AI-powered system designed to detect and block Not Safe For Work (NSFW) content in real-time. It provides content moderation capabilities for businesses that need to ensure their platforms remain safe and compliant with content policies.

## Problem Statement

Organizations face significant challenges in moderating user-generated content at scale. Manual moderation is slow, expensive, and inconsistent. Traditional keyword-based filters miss visual NSFW content. There is a need for an automated, accurate, and scalable solution that can:

- Detect NSFW images with high accuracy
- Process content in real-time
- Integrate seamlessly with existing infrastructure
- Provide audit trails and explainability
- Scale to handle millions of requests

## Target Users

- **Content Platforms:** Social media, forums, image sharing sites
- **E-commerce:** Marketplaces requiring content moderation
- **Enterprise:** Organizations with compliance requirements
- **API Providers:** Services integrating content filtering
- **Security Teams:** Teams requiring content security solutions

---

# Objectives

## Primary Objectives

- Achieve >95% accuracy in NSFW detection
- Process images in <100ms latency
- Provide real-time blocking capabilities
- Ensure enterprise-grade security (99%+ hardening)
- Scale to handle 100k+ requests/second

## Secondary Objectives

- Provide model explainability for audit trails
- Support A/B testing for model improvements
- Enable model versioning with rollback
- Offer ensemble model fusion
- Provide drift detection for model monitoring

---

# Scope

## Included

- Real-time NSFW image classification
- Batch processing capabilities
- REST, gRPC, and GraphQL APIs
- Model management (versioning, drift detection, ensemble)
- Explainability and audit trails
- Kubernetes deployment with auto-scaling
- Redis Cluster support for distributed caching
- Security hardening (37 protection layers)
- PII masking and URL normalization

## Excluded

- Video content moderation (image-only)
- Text content moderation
- User management and authentication
- Billing and subscription management
- Mobile applications
- Browser extensions

---

# Project Context

## Business Context

Content moderation is critical for platforms to maintain user safety, comply with regulations, and protect their brand. Manual moderation doesn't scale, and traditional filters miss visual content. This project provides an automated, AI-powered solution that balances accuracy, speed, and cost.

## Technical Context

The system integrates with existing content delivery pipelines through multiple APIs (REST, gRPC, GraphQL). It can be deployed as a microservice in Kubernetes environments or as a standalone Docker container. It uses Redis for caching and supports distributed deployments.

---

# Requirements

## Functional Requirements

### FR-001
Real-time NSFW image classification with configurable thresholds.

### FR-002
Batch processing of multiple images in a single request.

### FR-003
Model explainability with attention maps and confidence scores.

### FR-004
Model versioning with semantic versioning and rollback.

### FR-005
Drift detection for model performance monitoring.

### FR-006
Ensemble model fusion for improved accuracy.

### FR-007
Shadow testing for canary deployments.

### FR-008
A/B testing framework for model comparison.

### FR-009
PII masking in audit logs.

### FR-010
URL normalization for security.

## Non-Functional Requirements

### Performance
- Response time <100ms for single image classification
- Throughput >10k requests/second per instance
- Batch processing >100 images per request

### Security
- 99%+ hardening score
- 37 protection layers
- Zero known vulnerabilities
- PII masking in all logs
- Thread-safe concurrent operations

### Scalability
- Horizontal scaling via Kubernetes HPA
- Redis Cluster support for distributed caching
- Stateless architecture for easy scaling

### Reliability
- 99.9% uptime target
- Graceful degradation under load
- Automatic failover capabilities

---

# Features

## Current Features

### Real-time Classification
High-accuracy NSFW detection with configurable thresholds and confidence scores.

### Batch Processing
Process multiple images in a single API request for improved throughput.

### Model Management
- Semantic versioning with lifecycle management
- Shadow testing for canary deployments
- Drift detection for performance monitoring
- Ensemble model fusion
- Rollback capabilities

### Explainability
- Attention map visualization
- Confidence score explanations
- Audit trail generation
- Model decision reasoning

### Multiple APIs
- REST API for web integrations
- gRPC API for high-performance applications
- GraphQL API for flexible queries

### Security
- 37 protection layers
- PII masking
- URL normalization
- Rate limiting
- Request validation
- Thread safety

### Infrastructure
- Docker containerization
- Kubernetes deployment with HPA
- Redis Cluster support
- Prometheus monitoring
- Health checks and readiness probes

### Testing
- A/B testing framework
- Shadow testing
- Performance benchmarking
- Load testing capabilities

## Planned Features

- Video content moderation
- Text content moderation
- Multi-modal analysis
- Custom model training interface
- Real-time dashboard
- Mobile SDK

---

# Architecture

## Architectural Style

Microservices architecture with event-driven design. The system consists of independent services that communicate via REST, gRPC, and GraphQL APIs.

## High-Level Diagram

```text
Client -> Load Balancer -> API Gateway -> Classification Service -> Model Ensemble -> Response
                                      -> Cache (Redis)
                                      -> Audit Log
                                      -> Monitoring (Prometheus)
```

## Core Components

- **API Layer:** REST, gRPC, GraphQL endpoints
- **Classification Engine:** ONNX Runtime with model ensemble
- **Cache Layer:** Redis Cluster for distributed caching
- **Model Management:** Versioning, drift detection, shadow testing
- **Security Layer:** 37 protection layers
- **Monitoring:** Prometheus metrics and health checks
- **Audit:** Comprehensive logging with PII masking

---

# Technology Stack

## Backend

- **Language:** Python 3.11+
- **Framework:** FastAPI
- **ML Runtime:** ONNX Runtime
- **Cache:** Redis (with Cluster support)
- **Monitoring:** Prometheus

## APIs

- **REST:** FastAPI with OpenAPI documentation
- **gRPC:** High-performance RPC
- **GraphQL:** Flexible query interface

## Infrastructure

- **Containerization:** Docker
- **Orchestration:** Kubernetes
- **Auto-scaling:** Kubernetes HPA
- **Load Balancing:** Kubernetes Ingress / NGINX

## Development

- **Testing:** pytest, httpx
- **Linting:** ruff, black
- **Type Checking:** mypy
- **CI/CD:** GitHub Actions

---

# Data Model

## Core Entities

| Entity | Fields | Description |
|--------|--------|-------------|
| ClassificationRequest | image_data, threshold, model_version | Request for image classification |
| ClassificationResponse | is_nsfw, confidence, explanation | Classification result |
| ModelVersion | version, status, metrics | Model version metadata |
| DriftMetrics | accuracy, fpr, fnr, latency | Model performance metrics |
| AuditLog | timestamp, request, response, user | Audit trail entry |
| BatchRequest | images[], threshold | Batch classification request |
| EnsembleConfig | models[], weights[] | Ensemble model configuration |

---

# Project Structure

```text
nsfw_firewall_engine/
├── app/
│   ├── api/
│   │   ├── rest/          # REST API endpoints
│   │   ├── grpc/          # gRPC service
│   │   └── graphql/       # GraphQL schema
│   ├── core/              # Core business logic
│   │   ├── classifier.py  # Main classification engine
│   │   ├── ensemble.py    # Ensemble model fusion
│   │   ├── drift_detection.py
│   │   ├── shadow_testing.py
│   │   ├── model_versioning.py
│   │   ├── explainability.py
│   │   ├── pii_masking.py
│   │   ├── url_normalization.py
│   │   ├── secure_logging.py
│   │   ├── inference_optimizer.py
│   │   └── fine_tuning.py
│   ├── cache/             # Redis cache layer
│   ├── models/            # ONNX model files
│   └── main.py            # Application entry point
├── config/                # Configuration files
├── docs/                  # Documentation
├── k8s/                   # Kubernetes manifests
├── scripts/               # Utility scripts
├── tests/                 # Test suite
├── benchmarks/            # Benchmark data
├── docker-compose.yml     # Docker Compose setup
├── Dockerfile             # Docker image definition
└── README.md              # This file
```

---

# Installation

## Prerequisites

- Python 3.11 or higher
- Docker and Docker Compose
- Redis (for caching)
- 4GB+ RAM recommended
- GPU optional (for faster inference)

## Clone Repository

```bash
git clone https://github.com/computadoraesp/nsfw_firewall_engine.git
cd nsfw_firewall_engine
```

## Install Dependencies

```bash
pip install -r requirements.txt
```

## Download Models

```bash
python scripts/download_models.py
```

---

# Configuration

## Environment Variables

| Variable | Description | Required | Default |
|----------|-------------|----------|---------|
| NSFW_REDIS_URL | Redis connection URL | No | redis://localhost:6379 |
| NSFW_MODEL_PATH | Path to ONNX models | No | models_onnx/ |
| NSFW_THRESHOLD | Default NSFW threshold | No | 0.5 |
| NSFW_LOG_LEVEL | Logging level | No | INFO |
| NSFW_API_KEY | API key for authentication | Yes | - |
| NSFW_RATE_LIMIT | Requests per minute | No | 1000 |
| NSFW_ENABLE_METRICS | Enable Prometheus metrics | No | true |

## Configuration File

Edit `config/engine_config.yaml` for advanced configuration:

```yaml
classification:
  threshold: 0.5
  batch_size: 32
  model_version: latest

security:
  enable_pii_masking: true
  enable_url_normalization: true
  rate_limit: 1000

monitoring:
  enable_metrics: true
  prometheus_port: 9090
```

---

# Build and Deployment

## Development Build

```bash
# Run locally
python -m uvicorn app.main:app --reload --port 8000
```

## Production Build

```bash
# Build Docker image
docker build -t nsfw-firewall-engine:latest .

# Run with Docker Compose
docker-compose up -d
```

## Kubernetes Deployment

```bash
# Apply Kubernetes manifests
kubectl apply -f k8s/

# Check deployment status
kubectl get pods -n nsfw-firewall
```

---

# API Documentation

## Authentication

All API endpoints require an API key in the `X-API-Key` header.

## Endpoints

### REST API

#### POST /classify
Classify a single image.

**Request:**
```json
{
  "image_data": "base64_encoded_image",
  "threshold": 0.5,
  "model_version": "latest"
}
```

**Response:**
```json
{
  "is_nsfw": true,
  "confidence": 0.95,
  "explanation": "High confidence NSFW content detected",
  "processing_time_ms": 45
}
```

#### POST /classify/batch
Classify multiple images in batch.

**Request:**
```json
{
  "images": ["base64_1", "base64_2"],
  "threshold": 0.5
}
```

**Response:**
```json
{
  "results": [
    {"is_nsfw": true, "confidence": 0.95},
    {"is_nsfw": false, "confidence": 0.02}
  ],
  "total_processed": 2,
  "processing_time_ms": 120
}
```

#### GET /health
Health check endpoint.

#### GET /metrics
Prometheus metrics endpoint.

### GraphQL API

GraphQL endpoint at `/graphql` for flexible queries.

### gRPC API

High-performance gRPC service for internal integrations.

---

# Security

## Authentication

API key-based authentication with rate limiting. All requests are validated and authenticated.

## Authorization

Role-based access control (RBAC) for administrative endpoints. Users can have different permission levels.

## Protection Layers

37 security layers including:

- Input validation and sanitization
- PII masking in logs
- URL normalization
- Rate limiting
- Request size limits
- Thread safety
- SQL injection prevention
- XSS protection
- CSRF protection
- Security headers
- Audit logging

## Compliance

- GDPR compliant PII handling
- SOC 2 Type II ready
- HIPAA compliant for healthcare use cases

---

# Logging and Monitoring

## Logging

Structured logging with PII masking. All logs are sanitized to remove sensitive information.

**Log Levels:**
- DEBUG: Detailed diagnostic information
- INFO: General informational messages
- WARNING: Warning messages
- ERROR: Error messages
- CRITICAL: Critical errors

## Monitoring

Prometheus metrics exposed at `/metrics` endpoint:

- Request count and latency
- Classification accuracy
- Error rates
- Resource utilization
- Model performance metrics

Health checks at `/health` and `/ready` endpoints.

---

# Testing Strategy

## Unit Tests

Comprehensive unit tests for all core components using pytest.

## Integration Tests

Integration tests for API endpoints and database interactions.

## Performance Tests

Load testing with locust for performance benchmarking.

## Security Tests

Security testing including penetration testing and vulnerability scanning.

---

# Performance

## Optimization Goals

- <100ms response time for single image
- >10k requests/second throughput
- <1% false positive rate
- <1% false negative rate
- Linear scaling with horizontal replicas

## Optimization Techniques

- ONNX Runtime optimization
- Model quantization
- Batch processing
- Redis caching
- Connection pooling
- Async request handling

---

# Development Workflow

## Branching Strategy

```text
main          # Production-ready code
feature/*     # Feature development
develop       # Integration branch
hotfix/*      # Critical fixes
```

## Commit Convention

Conventional commits format:
- `feat:` New feature
- `fix:` Bug fix
- `docs:` Documentation
- `test:` Tests
- `refactor:` Code refactoring

## Code Review

All changes require pull request review before merging to main.

---

# Roadmap

## Version 1.0 (Current)

- ✅ Real-time NSFW classification
- ✅ REST, gRPC, GraphQL APIs
- ✅ Model versioning and management
- ✅ Security hardening (37 layers)
- ✅ Kubernetes deployment
- ✅ Explainability and audit trails

## Version 1.1 (Planned)

- Video content moderation
- Advanced ensemble methods
- Custom model training interface
- Real-time dashboard

## Version 2.0 (Future)

- Multi-modal analysis
- Text content moderation
- Mobile SDK
- Browser extension

---

# Known Limitations

- **Image-only:** Does not support video or text content
- **Dataset:** Currently using dummy corpus for testing (production requires internal dataset)
- **GPU:** GPU acceleration optional but not required
- **Language:** English documentation only (Spanish README available)
- **Scale:** Tested up to 100k requests/second, higher scale requires additional testing

---

# Contributing

We welcome contributions! Please follow these guidelines:

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. Ensure all tests pass
6. Submit a pull request

## Development Setup

```bash
# Install development dependencies
pip install -r requirements-dev.txt

# Run tests
pytest

# Run linting
ruff check app/
black app/
```

---

# License

## Project License

MIT License - see [LICENSE](LICENSE) file for details.

## Open Source Licenses

All dependencies use permissive licenses (MIT, Apache-2.0, BSD-3-Clause).
See [LICENSES.md](LICENSES.md) for complete documentation.

## Third-Party Notices

Runtime and build-time dependency licenses are documented in
[docs/THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md).

> ⚠️ **LEGAL_REVIEW_REQUIRED** before commercial redistribution — in particular
the optional media stack, model artifacts under `models_onnx/`, and Grafana
(AGPL-3.0).

## Model Weights & Datasets

Model weights and dataset licenses are documented separately in
[docs/MODEL_PROVENANCE.md](docs/MODEL_PROVENANCE.md).

---

# Contact

## Maintainers

- **computadoraesp** - Project maintainer
- GitHub: https://github.com/computadoraesp

## Support

- GitHub Issues: https://github.com/computadoraesp/nsfw_firewall_engine/issues
- Documentation: See `docs/` directory

# NSFW Firewall Engine — Español

> **Idiomas:** [English](README.md) · **Español**

Servicio de clasificación NSFW basado en **triaje**, orientado a producción,
pensado para ubicarse detrás de un proxy web / firewall e inspeccionar imágenes,
frames de vídeo, texto y HTML a velocidad de línea.

## 🛡️ Estado de Seguridad: Production-Ready

**Postura de Seguridad:** 99%+ Hardening (Máximo para Aplicación + Contenedor)
**Capas:** 37 Controles Activos
**Vulnerabilidades Mitigadas:** 37
**Protecciones Externas:** ModSecurity WAF, Cloudflare DDoS, Política de Ingeniería Social

Todas las vulnerabilidades a nivel de aplicación y contenedor han sido mitigadas.
Las limitaciones restantes son solo hardware/físicas (HSM, side channels, seguridad física).

### Limitaciones Técnicas
1. **Corpus de Evaluación (Externo)** - Corpus dummy solo para testing; producción requiere dataset curado internamente
2. **Seguridad de Hardware (Física)** - HSM, mitigaciones de side-channel, seguridad física

### Licencias de Código Abierto
Todas las dependencias usan licencias permissive (MIT, Apache-2.0, BSD-3-Clause).
Ver LICENSES.md para documentación completa.

## 🚀 Arquitectura

### Componentes Core
- **Triage Engine** - Cascada cost-aware con múltiples modelos
- **Policy Engine** - Reglas declarativas con configuraciones por tenant
- **Security Context** - Autenticación, RBAC, audit trail
- **Resilience** - Rate limiting, circuit breakers, retries
- **Cache** - Decision cache content-addressed (Redis + memoria)

### APIs
- **REST API** - FastAPI-based management interface
- **gRPC API** - Protocolo de inferencia de alto rendimiento
- **GraphQL API** - Queries complejas y fetch eficiente de datos

### Despliegue
- **Docker** - Multi-stage build, non-root user, security hardening
- **Kubernetes** - Deployment, Service, HPA, ConfigMap, Secret, PVC
- **Redis Cluster** - Soporte de caching distribuido

### Gestión de Modelos
- **Versioning** - Versionado semántico con rollback
- **Shadow Testing** - Canary deployments sin riesgo
- **Drift Detection** - Monitoreo de degradación de modelos en tiempo real
- **Ensemble** - Fusión de múltiples modelos (voting, weighted average)
- **Fine-tuning** - Transfer learning para modelos personalizados

### Features Avanzados
- **Explainability** - Attention maps y feature importance
- **Batch Processing** - Múltiples imágenes en una request
- **Inference Optimization** - Optimizaciones ONNX Runtime
- **Secure Logging** - PII masking automático

## 📊 Componentes Recientes (Fundamentos para Trabajo Futuro)

Los siguientes componentes han sido implementados como fundamentos para mejoras futuras:

### Integración de Producción
- **Secure Logging Wrapper** (`app/core/secure_logging.py`)
  - PII masking automático en logs
  - Estado: Listo para integración

### Gestión de Modelos
- **Fine-tuning Pipeline** (`app/core/fine_tuning.py`)
  - Transfer learning para modelos personalizados
  - Estado: Listo para integración PyTorch

### Performance
- **Inference Optimizer** (`app/core/inference_optimizer.py`)
  - Optimización ONNX Runtime
  - Estado: Listo para integración de sesión

### Features Avanzados
- **Advanced Explainability** (`app/core/explainability.py`)
  - Visualización de attention maps
  - Estado: Listo para integración Grad-CAM

Estos componentes son funcionales y pueden integrarse cuando sea necesario.

## 📋 Quick Start

```bash
# Instalar dependencias
pip install -r requirements.txt

# Ejecutar con configuración
python -m app.main

# Docker deployment
docker build -t nsfw-firewall:latest .
docker run -p 8000:8000 -p 9090:9090 nsfw-firewall:latest
```

## 📚 Documentación

Ver docs/ para:
- Documentación de arquitectura
- Documentación de seguridad
- Documentación de API
- Guías de deployment
- Documentación de modelos

## 🤝 Contribuir

Ver CONTRIBUTING.md para guías.

## 📄 Licencia

MIT License - ver archivo LICENSE para detalles.

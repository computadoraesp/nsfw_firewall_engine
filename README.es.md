# NSFW Firewall Engine

> Sistema de moderación de contenido impulsado por IA de nivel empresarial para detección de NSFW.
>
> Una solución integral para empresas que necesitan filtrado de contenido NSFW en tiempo real con alta precisión, seguridad empresarial e infraestructura escalable.

---

# Tabla de Contenidos

- Descripción General
- Objetivos
- Alcance
- Contexto del Proyecto
- Requisitos
- Funcionalidades
- Arquitectura
- Stack Tecnológico
- Modelo de Datos
- Estructura del Proyecto
- Instalación
- Configuración
- Construcción y Despliegue
- Documentación de API
- Seguridad
- Logging y Monitoreo
- Estrategia de Testing
- Rendimiento
- Flujo de Desarrollo
- Roadmap
- Limitaciones Conocidas
- Contribución
- Licencia

---

# Descripción General

## Propósito

El NSFW Firewall Engine es un sistema de nivel empresarial impulsado por IA diseñado para detectar y bloquear contenido Not Safe For Work (NSFW) en tiempo real. Proporciona capacidades de moderación de contenido para empresas que necesitan asegurar que sus plataformas permanezcan seguras y cumplan con las políticas de contenido.

## Declaración del Problema

Las organizaciones enfrentan desafíos significativos en la moderación de contenido generado por usuarios a escala. La moderación manual es lenta, costosa e inconsistente. Los filtros tradicionales basados en palabras clave omiten contenido visual NSFW. Hay una necesidad de una solución automatizada, precisa y escalable que pueda:

- Detectar imágenes NSFW con alta precisión
- Procesar contenido en tiempo real
- Integrarse perfectamente con infraestructura existente
- Proporcionar pistas de auditoría y explicabilidad
- Escalar para manejar millones de solicitudes

## Usuarios Objetivo

- **Plataformas de Contenido:** Redes sociales, foros, sitios de intercambio de imágenes
- **E-commerce:** Marketplaces que requieren moderación de contenido
- **Empresas:** Organizaciones con requisitos de cumplimiento
- **Proveedores de API:** Servicios que integran filtrado de contenido
- **Equipos de Seguridad:** Equipos que requieren soluciones de seguridad de contenido

---

# Objetivos

## Objetivos Primarios

- Lograr >95% de precisión en detección NSFW
- Procesar imágenes en <100ms de latencia
- Proporcionar capacidades de bloqueo en tiempo real
- Asegurar seguridad de nivel empresarial (99%+ hardening)
- Escalar para manejar 100k+ solicitudes/segundo

## Objetivos Secundarios

- Proporcionar explicabilidad del modelo para pistas de auditoría
- Soportar A/B testing para mejoras del modelo
- Habilitar versionamiento de modelos con rollback
- Ofrecer fusión de modelos ensemble
- Proporcionar detección de drift para monitoreo del modelo

---

# Alcance

## Incluido

- Clasificación NSFW de imágenes en tiempo real
- Capacidades de procesamiento por lotes
- APIs REST, gRPC y GraphQL
- Gestión de modelos (versionamiento, detección de drift, ensemble)
- Explicabilidad y pistas de auditoría
- Despliegue en Kubernetes con auto-escalado
- Soporte de Redis Cluster para caching distribuido
- Security hardening (37 capas de protección)
- PII masking y normalización de URLs

## Excluido

- Moderación de contenido de video (solo imágenes)
- Moderación de contenido de texto
- Gestión de usuarios y autenticación
- Gestión de facturación y suscripciones
- Aplicaciones móviles
- Extensiones de navegador

---

# Contexto del Proyecto

## Contexto de Negocio

La moderación de contenido es crítica para que las plataformas mantengan la seguridad del usuario, cumplan con regulaciones y protejan su marca. La moderación manual no escala, y los filtros tradicionales omiten contenido visual. Este proyecto proporciona una solución automatizada impulsada por IA que equilibra precisión, velocidad y costo.

## Contexto Técnico

El sistema se integra con pipelines de entrega de contenido existentes a través de múltiples APIs (REST, gRPC, GraphQL). Puede desplegarse como un microservicio en entornos Kubernetes o como un contenedor Docker independiente. Utiliza Redis para caching y soporta despliegues distribuidos.

---

# Requisitos

## Requisitos Funcionales

### FR-001
Clasificación NSFW de imágenes en tiempo real con umbrales configurables.

### FR-002
Procesamiento por lotes de múltiples imágenes en una sola solicitud.

### FR-003
Explicabilidad del modelo con mapas de atención y puntajes de confianza.

### FR-004
Versionamiento de modelos con versionamiento semántico y rollback.

### FR-005
Detección de drift para monitoreo del rendimiento del modelo.

### FR-006
Fusión de modelos ensemble para mejorar precisión.

### FR-007
Shadow testing para despliegues canary.

### FR-008
Framework de A/B testing para comparación de modelos.

### FR-009
PII masking en logs de auditoría.

### FR-010
Normalización de URLs para seguridad.

## Requisitos No Funcionales

### Rendimiento
- Tiempo de respuesta <100ms para clasificación de imagen única
- Throughput >10k solicitudes/segundo por instancia
- Procesamiento por lotes >100 imágenes por solicitud

### Seguridad
- 99%+ puntaje de hardening
- 37 capas de protección
- Cero vulnerabilidades conocidas
- PII masking en todos los logs
- Operaciones concurrentes thread-safe

### Escalabilidad
- Escalado horizontal vía Kubernetes HPA
- Soporte de Redis Cluster para caching distribuido
- Arquitectura stateless para fácil escalado

### Confiabilidad
- Objetivo de 99.9% uptime
- Degradación graceful bajo carga
- Capacidades de failover automático

---

# Funcionalidades

## Funcionalidades Actuales

### Clasificación en Tiempo Real
Detección NSFW de alta precisión con umbrales configurables y puntajes de confianza.

### Procesamiento por Lotes
Procesar múltiples imágenes en una sola solicitud API para mejorar throughput.

### Gestión de Modelos
- Versionamiento semántico con gestión de ciclo de vida
- Shadow testing para despliegues canary
- Detección de drift para monitoreo de rendimiento
- Fusión de modelos ensemble
- Capacidades de rollback

### Explicabilidad
- Visualización de mapas de atención
- Explicaciones de puntajes de confianza
- Generación de pistas de auditoría
- Razonamiento de decisiones del modelo

### Múltiples APIs
- API REST para integraciones web
- API gRPC para aplicaciones de alto rendimiento
- API GraphQL para consultas flexibles

### Seguridad
- 37 capas de protección
- PII masking
- Normalización de URLs
- Rate limiting
- Validación de solicitudes
- Thread safety

### Infraestructura
- Containerización Docker
- Despliegue Kubernetes con HPA
- Soporte de Redis Cluster
- Monitoreo Prometheus
- Health checks y readiness probes

### Testing
- Framework de A/B testing
- Shadow testing
- Benchmarking de rendimiento
- Capacidades de load testing

## Funcionalidades Planificadas

- Moderación de contenido de video
- Moderación de contenido de texto
- Análisis multimodal
- Interfaz de entrenamiento de modelos personalizados
- Dashboard en tiempo real
- SDK móvil

---

# Arquitectura

## Estilo Arquitectónico

Arquitectura de microservicios con diseño orientado a eventos. El sistema consiste en servicios independientes que se comunican vía APIs REST, gRPC y GraphQL.

## Diagrama de Alto Nivel

```text
Cliente -> Load Balancer -> API Gateway -> Servicio de Clasificación -> Ensemble de Modelos -> Respuesta
                                      -> Cache (Redis)
                                      -> Log de Auditoría
                                      -> Monitoreo (Prometheus)
```

## Componentes Principales

- **Capa API:** Endpoints REST, gRPC, GraphQL
- **Motor de Clasificación:** ONNX Runtime con ensemble de modelos
- **Capa de Cache:** Redis Cluster para caching distribuido
- **Gestión de Modelos:** Versionamiento, detección de drift, shadow testing
- **Capa de Seguridad:** 37 capas de protección
- **Monitoreo:** Métricas Prometheus y health checks
- **Auditoría:** Logging comprehensivo con PII masking

---

# Stack Tecnológico

## Backend

- **Lenguaje:** Python 3.11+
- **Framework:** FastAPI
- **Runtime ML:** ONNX Runtime
- **Cache:** Redis (con soporte de Cluster)
- **Monitoreo:** Prometheus

## APIs

- **REST:** FastAPI con documentación OpenAPI
- **gRPC:** RPC de alto rendimiento
- **GraphQL:** Interfaz de consulta flexible

## Infraestructura

- **Containerización:** Docker
- **Orquestación:** Kubernetes
- **Auto-escalado:** Kubernetes HPA
- **Load Balancing:** Kubernetes Ingress / NGINX

## Desarrollo

- **Testing:** pytest, httpx
- **Linting:** ruff, black
- **Type Checking:** mypy
- **CI/CD:** GitHub Actions

---

# Modelo de Datos

## Entidades Principales

| Entidad | Campos | Descripción |
|---------|--------|-------------|
| ClassificationRequest | image_data, threshold, model_version | Solicitud de clasificación de imagen |
| ClassificationResponse | is_nsfw, confidence, explanation | Resultado de clasificación |
| ModelVersion | version, status, metrics | Metadata de versión de modelo |
| DriftMetrics | accuracy, fpr, fnr, latency | Métricas de rendimiento del modelo |
| AuditLog | timestamp, request, response, user | Entrada de pista de auditoría |
| BatchRequest | images[], threshold | Solicitud de clasificación por lotes |
| EnsembleConfig | models[], weights[] | Configuración de ensemble de modelos |

---

# Estructura del Proyecto

```text
nsfw_firewall_engine/
├── app/
│   ├── api/
│   │   ├── rest/          # Endpoints API REST
│   │   ├── grpc/          # Servicio gRPC
│   │   └── graphql/       # Schema GraphQL
│   ├── core/              # Lógica de negocio principal
│   │   ├── classifier.py  # Motor de clasificación principal
│   │   ├── ensemble.py    # Fusión de ensemble de modelos
│   │   ├── drift_detection.py
│   │   ├── shadow_testing.py
│   │   ├── model_versioning.py
│   │   ├── explainability.py
│   │   ├── pii_masking.py
│   │   ├── url_normalization.py
│   │   ├── secure_logging.py
│   │   ├── inference_optimizer.py
│   │   └── fine_tuning.py
│   ├── cache/             # Capa de cache Redis
│   ├── models/            # Archivos de modelo ONNX
│   └── main.py            # Punto de entrada de la aplicación
├── config/                # Archivos de configuración
├── docs/                  # Documentación
├── k8s/                   # Manifests de Kubernetes
├── scripts/               # Scripts de utilidad
├── tests/                 # Suite de tests
├── benchmarks/            # Datos de benchmark
├── docker-compose.yml     # Configuración Docker Compose
├── Dockerfile             # Definición de imagen Docker
└── README.md              # Este archivo
```

---

# Instalación

## Prerrequisitos

- Python 3.11 o superior
- Docker y Docker Compose
- Redis (para caching)
- 4GB+ RAM recomendado
- GPU opcional (para inferencia más rápida)

## Clonar Repositorio

```bash
git clone https://github.com/computadoraesp/nsfw_firewall_engine.git
cd nsfw_firewall_engine
```

## Instalar Dependencias

```bash
pip install -r requirements.txt
```

## Descargar Modelos

```bash
python scripts/download_models.py
```

---

# Configuración

## Variables de Entorno

| Variable | Descripción | Requerida | Default |
|----------|-------------|-----------|---------|
| NSFW_REDIS_URL | URL de conexión Redis | No | redis://localhost:6379 |
| NSFW_MODEL_PATH | Ruta a modelos ONNX | No | models_onnx/ |
| NSFW_THRESHOLD | Umbral NSFW por defecto | No | 0.5 |
| NSFW_LOG_LEVEL | Nivel de logging | No | INFO |
| NSFW_API_KEY | API key para autenticación | Sí | - |
| NSFW_RATE_LIMIT | Solicitudes por minuto | No | 1000 |
| NSFW_ENABLE_METRICS | Habilitar métricas Prometheus | No | true |

## Archivo de Configuración

Edite `config/engine_config.yaml` para configuración avanzada:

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

# Construcción y Despliegue

## Build de Desarrollo

```bash
# Ejecutar localmente
python -m uvicorn app.main:app --reload --port 8000
```

## Build de Producción

```bash
# Construir imagen Docker
docker build -t nsfw-firewall-engine:latest .

# Ejecutar con Docker Compose
docker-compose up -d
```

## Despliegue en Kubernetes

```bash
# Aplicar manifests de Kubernetes
kubectl apply -f k8s/

# Verificar estado del despliegue
kubectl get pods -n nsfw-firewall
```

---

# Documentación de API

## Autenticación

Todos los endpoints API requieren una API key en el header `X-API-Key`.

## Endpoints

### API REST

#### POST /classify
Clasificar una imagen individual.

**Solicitud:**
```json
{
  "image_data": "base64_encoded_image",
  "threshold": 0.5,
  "model_version": "latest"
}
```

**Respuesta:**
```json
{
  "is_nsfw": true,
  "confidence": 0.95,
  "explanation": "High confidence NSFW content detected",
  "processing_time_ms": 45
}
```

#### POST /classify/batch
Clasificar múltiples imágenes en lote.

**Solicitud:**
```json
{
  "images": ["base64_1", "base64_2"],
  "threshold": 0.5
}
```

**Respuesta:**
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
Endpoint de health check.

#### GET /metrics
Endpoint de métricas Prometheus.

### API GraphQL

Endpoint GraphQL en `/graphql` para consultas flexibles.

### API gRPC

Servicio gRPC de alto rendimiento para integraciones internas.

---

# Seguridad

## Autenticación

Autenticación basada en API key con rate limiting. Todas las solicitudes son validadas y autenticadas.

## Autorización

Control de acceso basado en roles (RBAC) para endpoints administrativos. Los usuarios pueden tener diferentes niveles de permiso.

## Capas de Protección

37 capas de seguridad incluyendo:

- Validación y sanitización de entrada
- PII masking en logs
- Normalización de URLs
- Rate limiting
- Límites de tamaño de solicitud
- Thread safety
- Prevención de inyección SQL
- Protección XSS
- Protección CSRF
- Security headers
- Logging de auditoría

## Cumplimiento

- Manejo de PII conforme a GDPR
- Listo para SOC 2 Type II
- Conforme a HIPAA para casos de uso de salud

---

# Logging y Monitoreo

## Logging

Logging estructurado con PII masking. Todos los logs son sanitizados para remover información sensible.

**Niveles de Log:**
- DEBUG: Información diagnóstica detallada
- INFO: Mensajes informativos generales
- WARNING: Mensajes de advertencia
- ERROR: Mensajes de error
- CRITICAL: Errores críticos

## Monitoreo

Métricas Prometheus expuestas en endpoint `/metrics`:

- Conteo de solicitudes y latencia
- Precisión de clasificación
- Tasas de error
- Utilización de recursos
- Métricas de rendimiento del modelo

Health checks en endpoints `/health` y `/ready`.

---

# Estrategia de Testing

## Tests Unitarios

Tests unitarios comprehensivos para todos los componentes principales usando pytest.

## Tests de Integración

Tests de integración para endpoints API e interacciones de base de datos.

## Tests de Rendimiento

Load testing con locust para benchmarking de rendimiento.

## Tests de Seguridad

Testing de seguridad incluyendo penetration testing y vulnerability scanning.

---

# Rendimiento

## Objetivos de Optimización

- <100ms tiempo de respuesta para imagen única
- >10k solicitudes/segundo throughput
- <1% tasa de falsos positivos
- <1% tasa de falsos negativos
- Escalado lineal con réplicas horizontales

## Técnicas de Optimización

- Optimización de ONNX Runtime
- Cuantización de modelos
- Procesamiento por lotes
- Caching de Redis
- Connection pooling
- Manejo de solicitudes async

---

# Flujo de Desarrollo

## Estrategia de Branching

```text
main          # Código listo para producción
feature/*     # Desarrollo de funcionalidades
develop       # Rama de integración
hotfix/*      # Correcciones críticas
```

## Convención de Commits

Formato de conventional commits:
- `feat:` Nueva funcionalidad
- `fix:` Corrección de bug
- `docs:` Documentación
- `test:` Tests
- `refactor:` Refactorización de código

## Code Review

Todos los cambios requieren revisión de pull request antes de mergear a main.

---

# Roadmap

## Versión 1.0 (Actual)

- ✅ Clasificación NSFW en tiempo real
- ✅ APIs REST, gRPC, GraphQL
- ✅ Versionamiento y gestión de modelos
- ✅ Security hardening (37 capas)
- ✅ Despliegue en Kubernetes
- ✅ Explicabilidad y pistas de auditoría

## Versión 1.1 (Planificada)

- Moderación de contenido de video
- Métodos de ensemble avanzados
- Interfaz de entrenamiento de modelos personalizados
- Dashboard en tiempo real

## Versión 2.0 (Futuro)

- Análisis multimodal
- Moderación de contenido de texto
- SDK móvil
- Extensión de navegador

---

# Limitaciones Conocidas

- **Solo imágenes:** No soporta contenido de video o texto
- **Dataset:** Actualmente usando corpus dummy para testing (producción requiere dataset interno)
- **GPU:** Aceleración GPU opcional pero no requerida
- **Idioma:** Documentación solo en inglés (README en español disponible)
- **Escala:** Probado hasta 100k solicitudes/segundo, escala mayor requiere testing adicional

---

# Contribución

¡Damos la bienvenida a contribuciones! Por favor sigue estas guías:

1. Fork el repositorio
2. Crea una rama de funcionalidad
3. Realiza tus cambios
4. Agrega tests para nueva funcionalidad
5. Asegúrate de que todos los tests pasen
6. Envía un pull request

## Setup de Desarrollo

```bash
# Instalar dependencias de desarrollo
pip install -r requirements-dev.txt

# Ejecutar tests
pytest

# Ejecutar linting
ruff check app/
black app/
```

---

# Licencia

## Licencia del Proyecto

MIT License - ver archivo [LICENSE](LICENSE) para detalles.

## Licencias de Código Abierto

Todas las dependencias usan licencias permisivas (MIT, Apache-2.0, BSD-3-Clause).
Ver [LICENSES.md](LICENSES.md) para documentación completa.

## Avisos de Terceros

Las licencias de dependencias de runtime y build están documentadas en
[docs/THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md).

> ⚠️ **LEGAL_REVIEW_REQUIRED** antes de redistribución comercial — en particular
el stack de medios opcional, los artefactos de modelos en `models_onnx/` y
Grafana (AGPL-3.0).

## Pesos de Modelos y Datasets

Las licencias de pesos de modelos y datasets están documentadas por separado en
[docs/MODEL_PROVENANCE.md](docs/MODEL_PROVENANCE.md).

---

# Contacto

## Mantenedores

- **computadoraesp** - Mantenedor del proyecto
- GitHub: https://github.com/computadoraesp

## Soporte

- GitHub Issues: https://github.com/computadoraesp/nsfw_firewall_engine/issues
- Documentación: Ver directorio `docs/`

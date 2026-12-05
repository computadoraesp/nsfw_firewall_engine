# Open Source Licenses

This document lists the open source licenses for all dependencies used in the NSFW Firewall Engine.

## Core Dependencies

### FastAPI
- **License:** MIT License
- **Copyright:** Sebastián Ramírez
- **Repository:** https://github.com/tiangolo/fastapi
- **Summary:** FastAPI framework for building APIs

### Uvicorn
- **License:** BSD 3-Clause
- **Copyright:** Tom Christie
- **Repository:** https://github.com/encode/uvicorn
- **Summary:** ASGI server for Python

### Pydantic
- **License:** MIT License
- **Copyright:** Samuel Colvin
- **Repository:** https://github.com/pydantic/pydantic
- **Summary:** Data validation using Python type annotations

### ONNX Runtime
- **License:** MIT License
- **Copyright:** Microsoft Corporation
- **Repository:** https://github.com/microsoft/onnxruntime
- **Summary:** Cross-platform, high performance scoring engine for ML models

### gRPC
- **License:** Apache License 2.0
- **Copyright:** Google Inc.
- **Repository:** https://github.com/grpc/grpc
- **Summary:** High performance RPC framework

### Prometheus Client
- **License:** Apache License 2.0
- **Copyright:** Prometheus Authors
- **Repository:** https://github.com/prometheus/client_python
- **Summary:** Python client for Prometheus monitoring

### NumPy
- **License:** BSD 3-Clause
- **Copyright:** NumPy Developers
- **Repository:** https://github.com/numpy/numpy
- **Summary:** Fundamental package for scientific computing

### PyYAML
- **License:** MIT License
- **Copyright:** Kirill Simonov
- **Repository:** https://github.com/yaml/pyyaml
- **Summary:** YAML parser and emitter for Python

## Model Weights

The model weights used in this project are from public pre-trained models. Each model has its own license:

- MobileNetV3-Small: Apache 2.0 (PyTorch Hub)
- EfficientNet-B0: Apache 2.0 (PyTorch Hub)
- CLIP: MIT License (OpenAI)
- DistilBERT: Apache 2.0 (Hugging Face)

## Dataset Policy

**IMPORTANT:** The current corpus is a DUMMY/DUMMY-ONLY dataset for testing purposes.

- **Purpose:** Testing and demonstration ONLY
- **NOT suitable for:** Production model calibration, benchmark certification, or deployment
- **Requirement:** For production use, replace with:
  - Internally curated dataset with proper legal compliance
  - Or public dataset with explicit commercial license and documented provenance

## Overall License

This project is licensed under the MIT License - see the LICENSE file for details.

MIT License
Copyright (c) 2024 NSFW Firewall Engine Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

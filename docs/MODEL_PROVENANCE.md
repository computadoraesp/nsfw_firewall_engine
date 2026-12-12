# Model Provenance

This document records the provenance of every model artifact used by the NSFW Firewall Engine.
It is the single source of truth required by `pront.md` §4 (License & Provenance): a model may
only be promoted to `production` when its upstream license is recorded here **and** verified
against the upstream model card at fetch time (`scripts/fetch_pretrained.py` refuses to download
anything whose declared license does not match the expected value).

## License-cleared Hugging Face models (Premium / Deep paths)

These are the only external checkpoints cleared for use. All state **apache-2.0** covering
both code and weights, which is unambiguous for commercial use and redistribution.

| Registry key | Upstream repo | License | Input | Notes |
|--------------|---------------|---------|-------|-------|
| `premium_vit` | `Marqo/nsfw-image-detection-384` | apache-2.0 | 384px | ViT/timm (`vit_tiny_patch16_384`); the primary local artifact (`models_onnx/vit_nsfw.onnx`) |
| `premium_vit_224` | `Falconsai/nsfw_image_detection` | apache-2.0 | 224px | ViT-base via transformers; ~1.2M downloads; labels `normal`/`nsfw` |
| (candidate) | `AdamCodd/vit-base-nsfw-detector` | apache-2.0 | 224px | ViT-base, ships ONNX directly; evaluated by `adapters/vision.py::HuggingFaceViTAdapter` |
| `fast_efficientnet` | `viddexa/nsfw-detection-2-nano` | apache-2.0 | 224px | EfficientNet ~4M params; INT8-quantizable for the Fast-Path SLO |
| `deep_efficientnet` | `viddexa/nsfw-detection-2-mini` | apache-2.0 | 380px | EfficientNet ~17.7M params; deployed as Deep-Path in the cascade |

> **Deliberately excluded:** Nudita (AGPL-3.0) and OpenNSFW2 (unclear weight terms) are
> license-blocked in `adapters/vision.py` (`ModelStatus.BLOCKED`) and must not be added here
> without a license review. Adding them to `SOURCES` would route around §4.

## Torchvision baselines (converted locally)

| Model | Source (repo) | License | Checkpoint commit / tag | SHA-256 of ONNX artifact | Conversion script |
|-------|---------------|---------|-------------------------|--------------------------|-------------------|
| fast_path (MobileNetV3-Small) | https://github.com/pytorch/vision (MobileNetV3-Small) | MIT / apache-2.0 | `v0.1.0` (tag) | <SHA-256-PLACEHOLDER> | `scripts/convert_to_onnx.py` |
| deep_path (EfficientNet-B0) | https://github.com/pytorch/vision (EfficientNet-B0) | MIT / apache-2.0 | `v0.1.0` (tag) | <SHA-256-PLACEHOLDER> | `scripts/convert_to_onnx.py` |
| multimodal (ResNet-50) | https://github.com/pytorch/vision (ResNet-50) | MIT / apache-2.0 | `v0.1.0` (tag) | <SHA-256-PLACEHOLDER> | `scripts/convert_to_onnx.py` |
| text_path (DistilBERT) | https://github.com/huggingface/transformers (DistilBERT) | apache-2.0 | `v0.1.0` (tag) | N/A (ONNX not yet generated) | N/A (conversion TBD) |

## How to update this record

1. When a new checkpoint is downloaded, record its upstream URL, license, and commit/tag.
2. After running the conversion/fetch script, compute the SHA-256 of the resulting `.onnx`
   file (e.g., `sha256sum <file>` or `certutil -hashfile <file> SHA256` on Windows).
3. Fill the corresponding row and commit the updated file.

CI can be extended to validate the SHA-256 against the entry, and `scripts/verify_models.py`
checks that label sidecars cannot be swapped to invert decisions.

# Model Fetch & Conversion Pipeline

How to turn a license-cleared upstream checkpoint into deployable ONNX
artifacts. This is the **only supported path** — `scripts/download_and_convert.py`
is deprecated because it exported headless backbones (no class head, no license
check, no label sidecar) and produced artifacts the engine could not use.

## 1. Install export dependencies

```bash
pip install -e .[model-export]        # torch, transformers, timm, huggingface_hub
pip install -e .[fp16-export]        # only if you plan --fp16
```

CPU-only torch is enough for export; a GPU only speeds it up.

## 2. Dry-run: verify licenses without downloading

```bash
python scripts/fetch_pretrained.py --all --dry-run
```

Each source is checked against its declared Hugging Face license **at fetch
time**. If upstream changed the license, the script refuses — that is the §4
gate working, not a bug.

## 3. Fetch + export

```bash
# Everything, in order (stops reporting per-model; continues past failures
# only under --all and exits non-zero if any failed):
python scripts/fetch_pretrained.py --all

# Or one at a time:
python scripts/fetch_pretrained.py --model premium_vit            # -> vit_nsfw.onnx (384px)
python scripts/fetch_pretrained.py --model premium_vit_224        # -> vit_nsfw_224.onnx
python scripts/fetch_pretrained.py --model fast_efficientnet      # -> fast_efficientnet.onnx
python scripts/fetch_pretrained.py --model deep_efficientnet      # -> deep_efficientnet.onnx
```

Useful flags: `--opset 17` (default), `--fp16` (needs `fp16-export` extra),
`--static-batch` (pin batch axis to 1 — **required before INT8 quantization**),
`--cache-dir`, `--output-dir`.

Each run prints a JSON `provenance_record` — paste it into
`docs/MODEL_PROVENANCE.md`.

## 4. Lock the artifacts

```bash
python scripts/verify_models.py --write     # regenerate models_onnx/models.lock.json
python scripts/verify_models.py             # verify (CI gate)
```

## 5. Optional: INT8 quantization

```bash
python scripts/quantize_models.py           # CNN paths only (ConvInteger);
                                            # ViT/transformer models stay FP32/FP16
```

## 6. Gate

```bash
python scripts/production_gate.py           # must pass before deploy
```

## Available sources

| `--model` key      | Upstream repo                          | License    | Output artifact              |
|--------------------|----------------------------------------|------------|------------------------------|
| `premium_vit`      | Marqo/nsfw-image-detection-384          | apache-2.0 | `vit_nsfw.onnx` (384px, timm) |
| `premium_vit_224`  | Falconsai/nsfw_image_detection          | apache-2.0 | `vit_nsfw_224.onnx`           |
| `fast_efficientnet`| viddexa/nsfw-detection-2-nano           | apache-2.0 | `fast_efficientnet.onnx`      |
| `deep_efficientnet`| viddexa/nsfw-detection-2-mini           | apache-2.0 | `deep_efficientnet.onnx`      |

Excluded on purpose: Nudita (AGPL-3.0), OpenNSFW2 (unclear weight terms) —
see `adapters/vision.py::ModelStatus.BLOCKED`.

## Mapping artifacts to config

`config/engine_config.yaml` currently expects:

- `fast_path_model` → `models_onnx/fast_path_mobilenetv3.onnx`
- `deep_path_model` / `premium_model` → `models_onnx/vit_nsfw.onnx`
- `multimodal_model` → `models_onnx/multimodal_clip.onnx` (no cleared source —
  stage honestly reports stub until a compatible artifact is mounted)
- `text_model` → `models_onnx/text_distilbert.onnx`

If an export lands under a different filename, either pass `--output-dir`/rename
or update the config path — the label sidecar (`<name>.labels.json`) is written
next to the artifact automatically.

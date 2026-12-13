#!/usr/bin/env python3
"""DEPRECATED - do not use.

This script used to download ImageNet/CLIP/DistilBERT *backbones* and export
them to ONNX with no classification head, no license verification and no label
sidecar. The resulting artifacts (e.g. ``multimodal_clip.onnx`` exporting
``[1, 50, 768]`` patch tokens) cannot classify anything and were disabled for
exactly that reason.

Use the supported pipeline instead::

    pip install -e .[model-export]
    Python scripts/fetch_pretrained.py --model <key> --dry-run
    Python scripts/fetch_pretrained.py --model <key>
    Python scripts/verify_models.py --write

``fetch_pretrained.py`` verifies the upstream license at fetch time, pins the
commit SHA, writes the label sidecar and runs the post-export contract check.
"""

import sys


def main() -> int:
    print(
        "download_and_convert.py is deprecated and disabled.\n"
        "It exported headless backbones with no license check or label sidecar.\n"
        "Use scripts/fetch_pretrained.py instead - see its --help.\n"
        "Available sources: premium_vit, premium_vit_224, fast_efficientnet, "
        "deep_efficientnet",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

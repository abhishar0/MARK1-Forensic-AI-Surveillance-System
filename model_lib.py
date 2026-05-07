from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import cv2
import numpy as np
import torch
import yaml
from PIL import Image


@dataclass(frozen=True)
class LabelProfile:
    name: str
    threat: bool
    severity: str
    description: str
    prompts: list[str]


class ModelLoadError(RuntimeError):
    pass


class NeuralPreProcessor:
    """Transforms BGR OpenCV frames into CLIP-ready tensors."""

    def __init__(self, preprocess_fn):
        self.preprocess_fn = preprocess_fn

    def transform(self, frame: np.ndarray):
        rgb_image = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
        pil_image = Image.fromarray(rgb_image)
        return self.preprocess_fn(pil_image).unsqueeze(0)


class Model:
    """MARK-1 CLIP based zero-shot visual threat classifier."""

    def __init__(self, settings_path: str = "./settings.yaml"):
        self.logger = logging.getLogger("MARK1.NeuralEngine")
        self.settings_path = Path(settings_path)
        with self.settings_path.open("r", encoding="utf-8") as file:
            self.settings = yaml.safe_load(file)

        model_settings = self.settings["model-settings"]
        self.backend = model_settings.get("backend", "open_clip")
        self.device = self._resolve_device(model_settings.get("device", "auto"))
        self.model_name = model_settings.get("model-name", "ViT-B-32")
        self.pretrained = model_settings.get("pretrained", "openai")
        self.threshold = float(model_settings.get("prediction-threshold", 0.20))
        self.threat_threshold = float(model_settings.get("threat-threshold", self.threshold))
        self.top_k = int(model_settings.get("top-k", 5))

        self.label_profiles = self._load_label_profiles()
        self.default_label = self.settings["label-settings"].get("default-label", "normal behavior")
        self.labels = [label.name for label in self.label_profiles]
        self.label_by_prompt: list[LabelProfile] = []
        self.prompts: list[str] = []
        for profile in self.label_profiles:
            for prompt in profile.prompts:
                self.label_by_prompt.append(profile)
                self.prompts.append(f"a security camera frame showing {prompt}")

        self.model, preprocess_fn, self.tokenize = self._load_clip()
        self.processor = NeuralPreProcessor(preprocess_fn)
        self.text_features = self._vectorize_prompts()

    def _resolve_device(self, configured: str) -> str:
        if configured == "auto":
            return "cuda" if torch.cuda.is_available() else "cpu"
        if configured == "cuda" and not torch.cuda.is_available():
            self.logger.warning("CUDA requested but unavailable. Falling back to CPU.")
            return "cpu"
        return configured

    def _load_label_profiles(self) -> list[LabelProfile]:
        raw_labels = self.settings["label-settings"]["labels"]
        profiles: list[LabelProfile] = []
        for item in raw_labels:
            if isinstance(item, str):
                profiles.append(
                    LabelProfile(
                        name=item,
                        threat=item.lower() not in {"normal", "normal behavior", "phone", "bottle"},
                        severity="observe",
                        description=f"CLIP prompt match for {item}.",
                        prompts=[item],
                    )
                )
                continue
            name = item["name"]
            prompts = item.get("prompts") or [name]
            profiles.append(
                LabelProfile(
                    name=name,
                    threat=bool(item.get("threat", True)),
                    severity=item.get("severity", "medium"),
                    description=item.get("description", name),
                    prompts=list(prompts),
                )
            )
        return profiles

    def _load_clip(self):
        if self.backend == "open_clip":
            try:
                import open_clip
            except ImportError as exc:
                raise ModelLoadError(
                    "open_clip_torch is not installed. Install it with: python -m pip install open_clip_torch"
                ) from exc

            model, _, preprocess_fn = open_clip.create_model_and_transforms(
                self.model_name,
                pretrained=self.pretrained,
                device=self.device,
            )
            model.eval()
            return model, preprocess_fn, open_clip.get_tokenizer(self.model_name)

        if self.backend == "clip":
            try:
                import clip
            except ImportError as exc:
                raise ModelLoadError(
                    "The original OpenAI clip package is not installed. Use backend: open_clip or install CLIP."
                ) from exc
            model, preprocess_fn = clip.load(self.model_name, device=self.device)
            model.eval()
            return model, preprocess_fn, clip.tokenize

        raise ModelLoadError(f"Unsupported CLIP backend: {self.backend}")

    @torch.no_grad()
    def _vectorize_prompts(self):
        tokens = self.tokenize(self.prompts).to(self.device)
        features = self.model.encode_text(tokens)
        return features / features.norm(dim=-1, keepdim=True)

    def get_profile(self, label: str) -> LabelProfile:
        for profile in self.label_profiles:
            if profile.name == label:
                return profile
        return LabelProfile(label, False, "unknown", label, [label])

    @torch.no_grad()
    def predict(self, frame: np.ndarray) -> dict[str, Any]:
        image_input = self.processor.transform(frame).to(self.device)
        image_features = self.model.encode_image(image_input)
        image_features /= image_features.norm(dim=-1, keepdim=True)

        similarity = (image_features @ self.text_features.T)[0]
        if hasattr(self.model, "logit_scale"):
            scale = self.model.logit_scale.exp().clamp(max=100)
        else:
            scale = torch.tensor(100.0, device=self.device)
        probabilities = (scale * similarity).softmax(dim=0)
        top_values, top_indices = probabilities.topk(min(self.top_k, len(self.prompts)))

        label_scores: dict[str, dict[str, Any]] = {}
        for value, index in zip(top_values.tolist(), top_indices.tolist()):
            profile = self.label_by_prompt[index]
            existing = label_scores.get(profile.name)
            if existing is None or value > existing["confidence"]:
                label_scores[profile.name] = {
                    "label": profile.name,
                    "confidence": float(value),
                    "threat": profile.threat,
                    "severity": profile.severity,
                    "description": profile.description,
                    "prompt": self.prompts[index],
                    "raw_similarity": float(similarity[index].item()),
                }

        ranked = sorted(label_scores.values(), key=lambda item: item["confidence"], reverse=True)
        best = ranked[0] if ranked else {
            "label": self.default_label,
            "confidence": 0.0,
            "threat": False,
            "severity": "normal",
            "description": "No confident CLIP match.",
            "prompt": "",
        }

        profile = self.get_profile(best["label"])
        required_threshold = self.threat_threshold if profile.threat else self.threshold
        if best["confidence"] < required_threshold:
            profile = self.get_profile(self.default_label)
            best = {
                "label": self.default_label,
                "confidence": float(best["confidence"]),
                "threat": False,
                "severity": profile.severity,
                "description": "Confidence below alert threshold; treating scene as normal pending more evidence.",
                "prompt": "",
            }

        return {
            **best,
            "top_matches": ranked,
            "device": self.device,
            "model": self.model_name,
            "backend": self.backend,
        }

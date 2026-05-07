from __future__ import annotations

import csv
import hashlib
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any

import cv2
import numpy as np


class ForensicEngine:
    """Archives snapshots and tamper-evident JSON/CSV incident reports."""

    def __init__(
        self,
        report_dir: str = "MARK1_REPORTS",
        evidence_dir: str = "MARK1_EVIDENCE",
        video_report_dir: str = "MARK1_VIDEO ANALYSIS REPORT",
    ):
        self.report_dir = Path(report_dir)
        self.evidence_dir = Path(evidence_dir)
        self.video_report_dir = Path(video_report_dir)
        self.report_dir.mkdir(parents=True, exist_ok=True)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.video_report_dir.mkdir(parents=True, exist_ok=True)
        self.index_path = self.report_dir / "incident_index.csv"
        self.video_index_path = self.video_report_dir / "video_analysis_index.csv"

    def generate_report(
        self,
        prediction: dict[str, Any],
        subject_count: int,
        frame: np.ndarray,
        camera_index: int,
        validated: bool,
    ) -> dict[str, Any]:
        now = datetime.now()
        timestamp = now.strftime("%Y%m%d_%H%M%S_%f")
        incident_id = f"MARK1-{timestamp}"
        image_path = self.evidence_dir / f"SNAPSHOT_{timestamp}.jpg"
        report_path = self.report_dir / f"INCIDENT_{timestamp}.json"

        cv2.imwrite(str(image_path), frame)
        image_hash = self._sha256_file(image_path)

        report_data = {
            "incident_id": incident_id,
            "description": prediction.get("description", ""),
            "date": now.strftime("%Y-%m-%d"),
            "time": now.strftime("%H:%M:%S"),
            "timestamp_iso": now.isoformat(timespec="seconds"),
            "unix_timestamp": now.timestamp(),
            "type_of_violence_or_anomaly": prediction.get("label", "unknown"),
            "confidence": round(float(prediction.get("confidence", 0.0)), 6),
            "severity": prediction.get("severity", "unknown"),
            "is_threat": bool(prediction.get("threat", False)),
            "validated_by_temporal_monitor": bool(validated),
            "subject_count": int(subject_count),
            "camera_index": int(camera_index),
            "clip_backend": prediction.get("backend", ""),
            "clip_model": prediction.get("model", ""),
            "compute_device": prediction.get("device", ""),
            "top_matches": prediction.get("top_matches", []),
            "evidence_snapshot": os.path.abspath(image_path),
            "snapshot_sha256": image_hash,
        }
        report_hash = self._sha256_json(report_data)
        report_data["report_sha256"] = report_hash

        with report_path.open("w", encoding="utf-8") as file:
            json.dump(report_data, file, indent=2)

        self._append_index(report_path, report_data)
        report_data["report_location"] = os.path.abspath(report_path)
        return report_data

    def save_video_evidence_frame(
        self,
        video_stem: str,
        frame: np.ndarray,
        frame_number: int,
        video_time_seconds: float,
        prediction: dict[str, Any],
    ) -> dict[str, Any]:
        now = datetime.now()
        timestamp = now.strftime("%Y%m%d_%H%M%S_%f")
        safe_stem = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in video_stem)[:80]
        image_path = self.evidence_dir / f"VIDEO_{safe_stem}_{frame_number}_{timestamp}.jpg"
        cv2.imwrite(str(image_path), frame)
        return {
            "frame_number": int(frame_number),
            "video_time_seconds": round(float(video_time_seconds), 3),
            "label": prediction.get("label", "unknown"),
            "confidence": round(float(prediction.get("confidence", 0.0)), 6),
            "severity": prediction.get("severity", "unknown"),
            "description": prediction.get("description", ""),
            "snapshot_path": os.path.abspath(image_path),
            "snapshot_sha256": self._sha256_file(image_path),
        }

    def generate_video_report(self, analysis_data: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now()
        timestamp = now.strftime("%Y%m%d_%H%M%S_%f")
        report_id = f"MARK1-VIDEO-{timestamp}"
        report_path = self.video_report_dir / f"VIDEO_ANALYSIS_{timestamp}.json"

        report_data = {
            "report_id": report_id,
            "analysis_type": "video_file",
            "date": now.strftime("%Y-%m-%d"),
            "time": now.strftime("%H:%M:%S"),
            "timestamp_iso": now.isoformat(timespec="seconds"),
            "unix_timestamp": now.timestamp(),
            **analysis_data,
        }
        report_data["report_sha256"] = self._sha256_json(report_data)

        with report_path.open("w", encoding="utf-8") as file:
            json.dump(report_data, file, indent=2)

        report_data["report_location"] = os.path.abspath(report_path)
        self._append_video_index(report_path, report_data)
        return report_data

    def _append_index(self, report_path: Path, data: dict[str, Any]) -> None:
        fields = [
            "incident_id",
            "timestamp_iso",
            "type_of_violence_or_anomaly",
            "confidence",
            "severity",
            "subject_count",
            "evidence_snapshot",
            "report_sha256",
            "report_location",
        ]
        row = {field: data.get(field, "") for field in fields}
        row["report_location"] = os.path.abspath(report_path)
        write_header = not self.index_path.exists()
        with self.index_path.open("a", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=fields)
            if write_header:
                writer.writeheader()
            writer.writerow(row)

    def _append_video_index(self, report_path: Path, data: dict[str, Any]) -> None:
        fields = [
            "report_id",
            "timestamp_iso",
            "video_file",
            "threat_detected",
            "dominant_detection",
            "highest_confidence",
            "frames_analyzed",
            "evidence_snapshot_count",
            "report_sha256",
            "report_location",
        ]
        row = {field: data.get(field, "") for field in fields}
        row["report_location"] = os.path.abspath(report_path)
        write_header = not self.video_index_path.exists()
        with self.video_index_path.open("a", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=fields)
            if write_header:
                writer.writeheader()
            writer.writerow(row)

    @staticmethod
    def _sha256_file(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as file:
            for chunk in iter(lambda: file.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    @staticmethod
    def _sha256_json(payload: dict[str, Any]) -> str:
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

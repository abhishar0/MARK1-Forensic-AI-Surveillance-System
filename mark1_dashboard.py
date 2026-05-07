from __future__ import annotations

import os
import queue
import threading
import time
import tkinter as tk
from collections import Counter, defaultdict
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import cv2
import yaml
from PIL import Image, ImageTk

from forensic_engine import ForensicEngine
from model_lib import Model, ModelLoadError


BASE_DIR = Path(__file__).resolve().parent
SETTINGS_PATH = BASE_DIR / "settings.yaml"


class TemporalMonitor:
    """Requires a threat to persist across multiple analyzed frames."""

    def __init__(self, persistence_limit: int = 3, cooldown_seconds: int = 12):
        self.limit = persistence_limit
        self.cooldown_seconds = cooldown_seconds
        self.counter = 0
        self.current_threat = None
        self.last_saved_at = 0.0

    def validate(self, prediction: dict) -> bool:
        label = prediction.get("label")
        if prediction.get("threat"):
            if label == self.current_threat:
                self.counter += 1
            else:
                self.current_threat = label
                self.counter = 1
            return self.counter >= self.limit

        self.counter = 0
        self.current_threat = None
        return False

    def can_archive(self) -> bool:
        return time.time() - self.last_saved_at >= self.cooldown_seconds

    def mark_archived(self) -> None:
        self.last_saved_at = time.time()


class LoginFrame(ttk.Frame):
    def __init__(self, master: tk.Tk, on_success):
        super().__init__(master, padding=32)
        self.on_success = on_success
        with SETTINGS_PATH.open("r", encoding="utf-8") as file:
            self.settings = yaml.safe_load(file)

        self.columnconfigure(0, weight=1)
        title = ttk.Label(self, text="MARK-1 Security Dashboard", style="Title.TLabel")
        title.grid(row=0, column=0, sticky="ew", pady=(20, 8))
        ttk.Label(
            self,
            text="Admin login protects the webcam dashboard, threat monitor, evidence snapshots, and reports.",
            style="Muted.TLabel",
            wraplength=520,
        ).grid(row=1, column=0, sticky="ew", pady=(0, 24))

        form = ttk.Frame(self)
        form.grid(row=2, column=0)
        ttk.Label(form, text="Admin ID").grid(row=0, column=0, sticky="w", pady=(0, 6))
        self.user_var = tk.StringVar(value="abhishar")
        ttk.Entry(form, textvariable=self.user_var, width=34).grid(row=1, column=0, pady=(0, 14))
        ttk.Label(form, text="Password").grid(row=2, column=0, sticky="w", pady=(0, 6))
        self.pass_var = tk.StringVar(value="")
        password = ttk.Entry(form, textvariable=self.pass_var, width=34, show="*")
        password.grid(row=3, column=0, pady=(0, 18))
        password.bind("<Return>", lambda _event: self.login())

        ttk.Button(form, text="Login", command=self.login, style="Accent.TButton").grid(row=4, column=0, sticky="ew")
        self.status = ttk.Label(form, text="", style="Error.TLabel")
        self.status.grid(row=5, column=0, sticky="ew", pady=(12, 0))
        password.focus_set()

    def login(self):
        auth = self.settings.get("auth", {})
        if self.user_var.get() == auth.get("admin-id") and self.pass_var.get() == auth.get("password"):
            self.on_success()
            return
        self.status.configure(text="Invalid login. Use the configured Mark-1 admin credentials.")


class DashboardFrame(ttk.Frame):
    def __init__(self, master: tk.Tk):
        super().__init__(master, padding=16)
        self.master = master
        with SETTINGS_PATH.open("r", encoding="utf-8") as file:
            self.settings = yaml.safe_load(file)
        runtime = self.settings.get("runtime-settings", {})
        self.camera_index = int(runtime.get("camera-index", 0))
        self.analysis_every = max(1, int(runtime.get("analysis-every-n-frames", 8)))

        self.model: Model | None = None
        self.model_error: str | None = None
        self.forensics = ForensicEngine(
            report_dir=str(BASE_DIR / "MARK1_REPORTS"),
            evidence_dir=str(BASE_DIR / "MARK1_EVIDENCE"),
            video_report_dir=str(BASE_DIR / self.settings.get("video-analysis", {}).get("report-dir", "MARK1_VIDEO ANALYSIS REPORT")),
        )
        self.monitor = TemporalMonitor(
            persistence_limit=int(runtime.get("persistence-limit", 3)),
            cooldown_seconds=int(runtime.get("evidence-cooldown-seconds", 12)),
        )
        self.face_cascade = cv2.CascadeClassifier(cv2.data.haarcascades + "haarcascade_frontalface_default.xml")
        self.profile_cascade = cv2.CascadeClassifier(cv2.data.haarcascades + "haarcascade_profileface.xml")

        self.cap = None
        self.running = False
        self.frame_counter = 0
        self.last_prediction = self._normal_prediction()
        self.last_frame = None
        self.last_report = None
        self.subject_count = 0
        self.model_queue: queue.Queue = queue.Queue()
        self.video_queue: queue.Queue = queue.Queue()
        self.video_analysis_running = False

        self._build_ui()
        self._load_model_async()

    def _build_ui(self):
        self.columnconfigure(0, weight=3)
        self.columnconfigure(1, weight=1)
        self.rowconfigure(1, weight=1)

        banner = ttk.Label(
            self,
            text=(
                "Live CLIP analysis: Start Camera opens your webcam, Stop Camera closes it, "
                "Manual Snapshot saves the current frame, Analyze Video tests uploaded clips, and the folder buttons open saved evidence and reports. "
                "Green means normal/observe; red means Mark-1 sees a possible threat that needs human review."
            ),
            style="Banner.TLabel",
            wraplength=1180,
            padding=12,
        )
        banner.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 12))

        video_panel = ttk.Frame(self, style="Panel.TFrame", padding=10)
        video_panel.grid(row=1, column=0, sticky="nsew", padx=(0, 12))
        video_panel.columnconfigure(0, weight=1)
        video_panel.rowconfigure(0, weight=1)
        self.video_label = ttk.Label(video_panel, text="Camera stopped", anchor="center", style="Camera.TLabel")
        self.video_label.grid(row=0, column=0, sticky="nsew")

        side = ttk.Frame(self, style="Panel.TFrame", padding=14)
        side.grid(row=1, column=1, sticky="nsew")
        side.columnconfigure(0, weight=1)

        ttk.Label(side, text="Detection Status", style="Section.TLabel").grid(row=0, column=0, sticky="ew")
        self.status_label = ttk.Label(side, text="MODEL LOADING", style="WarnStatus.TLabel", anchor="center")
        self.status_label.grid(row=1, column=0, sticky="ew", pady=(8, 8))
        self.confidence_var = tk.StringVar(value="Confidence: --")
        ttk.Label(side, textvariable=self.confidence_var, style="Metric.TLabel").grid(row=2, column=0, sticky="ew")
        self.subject_var = tk.StringVar(value="Tracked subjects: 0")
        ttk.Label(side, textvariable=self.subject_var, style="Metric.TLabel").grid(row=3, column=0, sticky="ew", pady=(4, 16))

        ttk.Label(side, text="Top CLIP Matches", style="Section.TLabel").grid(row=4, column=0, sticky="ew", pady=(8, 6))
        self.matches_text = tk.Text(side, height=8, width=34, wrap="word", relief="flat", bg="#111827", fg="#E5E7EB")
        self.matches_text.grid(row=5, column=0, sticky="ew")
        self.matches_text.configure(state="disabled")

        ttk.Label(side, text="Controls", style="Section.TLabel").grid(row=6, column=0, sticky="ew", pady=(18, 8))
        controls = ttk.Frame(side)
        controls.grid(row=7, column=0, sticky="ew")
        controls.columnconfigure((0, 1), weight=1)
        ttk.Button(controls, text="Start Camera", command=self.start_camera, style="Accent.TButton").grid(row=0, column=0, sticky="ew", padx=(0, 6), pady=4)
        ttk.Button(controls, text="Stop Camera", command=self.stop_camera).grid(row=0, column=1, sticky="ew", padx=(6, 0), pady=4)
        ttk.Button(controls, text="Manual Snapshot", command=self.manual_snapshot).grid(row=1, column=0, columnspan=2, sticky="ew", pady=4)
        ttk.Button(controls, text="Analyze Video", command=self.select_video_for_analysis, style="Accent.TButton").grid(row=2, column=0, columnspan=2, sticky="ew", pady=4)
        ttk.Button(controls, text="Open Evidence", command=lambda: self.open_folder(BASE_DIR / "MARK1_EVIDENCE")).grid(row=3, column=0, sticky="ew", padx=(0, 6), pady=4)
        ttk.Button(controls, text="Open Reports", command=lambda: self.open_folder(BASE_DIR / "MARK1_REPORTS")).grid(row=3, column=1, sticky="ew", padx=(6, 0), pady=4)
        ttk.Button(
            controls,
            text="Open Video Reports",
            command=lambda: self.open_folder(BASE_DIR / self.settings.get("video-analysis", {}).get("report-dir", "MARK1_VIDEO ANALYSIS REPORT")),
        ).grid(row=4, column=0, columnspan=2, sticky="ew", pady=4)

        ttk.Label(side, text="Latest Evidence", style="Section.TLabel").grid(row=8, column=0, sticky="ew", pady=(18, 6))
        self.report_var = tk.StringVar(value="No threat evidence saved yet.")
        ttk.Label(side, textvariable=self.report_var, style="Muted.TLabel", wraplength=340).grid(row=9, column=0, sticky="ew")

        self.model_var = tk.StringVar(value="Loading CLIP model...")
        ttk.Label(side, textvariable=self.model_var, style="Muted.TLabel", wraplength=340).grid(row=10, column=0, sticky="ew", pady=(18, 0))

        self.video_var = tk.StringVar(value="Video analysis: idle.")
        ttk.Label(side, textvariable=self.video_var, style="Muted.TLabel", wraplength=340).grid(row=11, column=0, sticky="ew", pady=(12, 0))

    def _load_model_async(self):
        def worker():
            try:
                self.model_queue.put(("model", Model(settings_path=str(SETTINGS_PATH))))
            except Exception as exc:
                self.model_queue.put(("error", exc))

        threading.Thread(target=worker, daemon=True).start()
        self.after(250, self._check_model_queue)

    def _check_model_queue(self):
        try:
            kind, payload = self.model_queue.get_nowait()
        except queue.Empty:
            self.after(250, self._check_model_queue)
            return

        if kind == "model":
            self.model = payload
            self.model_var.set(f"CLIP ready: {self.model.backend} {self.model.model_name} on {self.model.device}")
            self.status_label.configure(text="READY", style="SafeStatus.TLabel")
        else:
            self.model_error = str(payload)
            if isinstance(payload, ModelLoadError):
                self.model_error = str(payload)
            self.model_var.set(f"CLIP failed to load: {self.model_error}")
            self.status_label.configure(text="MODEL ERROR", style="ThreatStatus.TLabel")

    def start_camera(self):
        if self.video_analysis_running:
            messagebox.showinfo("Video analysis running", "Please wait for the video analysis to finish before starting the camera.")
            return
        if self.model is None:
            if self.model_error:
                messagebox.showerror("Model error", self.model_error)
                return
            messagebox.showinfo("Model loading", "Please wait until the CLIP model is ready.")
            return
        if self.running:
            return
        self.cap = cv2.VideoCapture(self.camera_index, cv2.CAP_DSHOW)
        if not self.cap.isOpened():
            self.cap = cv2.VideoCapture(self.camera_index)
        if not self.cap.isOpened():
            messagebox.showerror("Camera error", f"Could not open webcam index {self.camera_index}.")
            return
        self.running = True
        self.frame_counter = 0
        self._update_frame()

    def stop_camera(self):
        self.running = False
        if self.cap is not None:
            self.cap.release()
            self.cap = None
        self.video_label.configure(image="", text="Camera stopped")

    def _update_frame(self):
        if not self.running or self.cap is None:
            return

        ret, frame = self.cap.read()
        if not ret:
            self.stop_camera()
            messagebox.showerror("Camera error", "The webcam stopped returning frames.")
            return

        self.frame_counter += 1
        self.last_frame = frame.copy()
        self.subject_count = self._count_subjects(frame)

        if self.frame_counter % self.analysis_every == 0 and self.model is not None:
            self.last_prediction = self.model.predict(frame)
            validated = self.monitor.validate(self.last_prediction)
            if validated and self.monitor.can_archive():
                self.last_report = self.forensics.generate_report(
                    self.last_prediction,
                    self.subject_count,
                    frame,
                    self.camera_index,
                    validated=True,
                )
                self.monitor.mark_archived()
                self.report_var.set(
                    f"{self.last_report['incident_id']} saved\n"
                    f"{self.last_report['type_of_violence_or_anomaly']} | "
                    f"{self.last_report['confidence']:.2%}\n"
                    f"Hash: {self.last_report['report_sha256'][:18]}..."
                )

        display = self._draw_overlay(frame.copy(), self.last_prediction)
        self._show_frame(display)
        self._update_status_panel()
        self.after(20, self._update_frame)

    def _draw_overlay(self, frame, prediction):
        threat = bool(prediction.get("threat"))
        color = (0, 0, 255) if threat else (0, 180, 0)
        label = prediction.get("label", "normal behavior")
        confidence = float(prediction.get("confidence", 0.0))
        status = "THREAT REVIEW REQUIRED" if threat else "NORMAL / OBSERVE"

        cv2.rectangle(frame, (0, 0), (760, 118), (20, 24, 32), -1)
        cv2.putText(frame, f"MARK-1 ANALYSIS: {label.upper()} ({confidence:.1%})", (18, 38), cv2.FONT_HERSHEY_SIMPLEX, 0.85, color, 2)
        cv2.putText(frame, status, (18, 74), cv2.FONT_HERSHEY_SIMPLEX, 0.8, color, 2)
        cv2.putText(frame, f"Tracked subjects: {self.subject_count}", (18, 105), cv2.FONT_HERSHEY_SIMPLEX, 0.62, (230, 230, 230), 1)
        return frame

    def _show_frame(self, frame):
        frame = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
        image = Image.fromarray(frame)
        image.thumbnail((980, 620), Image.Resampling.LANCZOS)
        photo = ImageTk.PhotoImage(image=image)
        self.video_label.configure(image=photo, text="")
        self.video_label.image = photo

    def _update_status_panel(self):
        prediction = self.last_prediction
        threat = bool(prediction.get("threat"))
        label = prediction.get("label", "normal behavior").upper()
        confidence = float(prediction.get("confidence", 0.0))
        self.status_label.configure(
            text=label,
            style="ThreatStatus.TLabel" if threat else "SafeStatus.TLabel",
        )
        self.confidence_var.set(f"Confidence: {confidence:.2%}")
        self.subject_var.set(f"Tracked subjects: {self.subject_count}")
        top_matches = prediction.get("top_matches", [])
        lines = []
        for item in top_matches[:5]:
            prefix = "ALERT" if item.get("threat") else "OK"
            lines.append(f"{prefix}  {item['label']}  {float(item['confidence']):.2%}")
        self.matches_text.configure(state="normal")
        self.matches_text.delete("1.0", "end")
        self.matches_text.insert("1.0", "\n".join(lines) or "No analysis yet.")
        self.matches_text.configure(state="disabled")

    def manual_snapshot(self):
        if self.last_frame is None:
            messagebox.showinfo("No frame", "Start the camera before saving a snapshot.")
            return
        report = self.forensics.generate_report(
            self.last_prediction,
            self.subject_count,
            self.last_frame,
            self.camera_index,
            validated=False,
        )
        self.last_report = report
        self.report_var.set(
            f"Manual snapshot saved: {report['incident_id']}\n"
            f"Hash: {report['report_sha256'][:18]}..."
        )
        messagebox.showinfo("Snapshot saved", "Evidence image and JSON report were saved.")

    def select_video_for_analysis(self):
        if self.video_analysis_running:
            messagebox.showinfo("Video analysis running", "Mark-1 is already analyzing a video.")
            return
        if self.model is None:
            if self.model_error:
                messagebox.showerror("Model error", self.model_error)
                return
            messagebox.showinfo("Model loading", "Please wait until the CLIP model is ready.")
            return

        extensions = self.settings.get("video-analysis", {}).get("supported-formats", [])
        pattern = " ".join(f"*{ext}" for ext in extensions) or "*.mp4 *.avi *.mov *.mkv *.webm"
        video_path = filedialog.askopenfilename(
            title="Choose a video clip for Mark-1 analysis",
            filetypes=[
                ("Video files", pattern),
                ("All files", "*.*"),
            ],
        )
        if not video_path:
            return

        self.stop_camera()
        self.video_analysis_running = True
        self.video_var.set(f"Video analysis started: {Path(video_path).name}")
        self.status_label.configure(text="ANALYZING VIDEO", style="WarnStatus.TLabel")
        self.video_label.configure(image="", text="Analyzing selected video...")

        threading.Thread(target=self._analyze_video_worker, args=(Path(video_path),), daemon=True).start()
        self.after(250, self._check_video_queue)

    def _analyze_video_worker(self, video_path: Path):
        try:
            report = self._analyze_video_file(video_path)
            self.video_queue.put(("complete", report))
        except Exception as exc:
            self.video_queue.put(("error", exc))

    def _check_video_queue(self):
        try:
            while True:
                kind, payload = self.video_queue.get_nowait()
                if kind == "progress":
                    self.video_var.set(payload)
                elif kind == "preview":
                    self._show_frame(payload)
                elif kind == "complete":
                    self.video_analysis_running = False
                    self._handle_video_report(payload)
                    return
                elif kind == "error":
                    self.video_analysis_running = False
                    self.video_var.set(f"Video analysis failed: {payload}")
                    self.status_label.configure(text="VIDEO ERROR", style="ThreatStatus.TLabel")
                    messagebox.showerror("Video analysis failed", str(payload))
                    return
        except queue.Empty:
            pass

        if self.video_analysis_running:
            self.after(250, self._check_video_queue)

    def _analyze_video_file(self, video_path: Path) -> dict:
        if self.model is None:
            raise RuntimeError("CLIP model is not ready.")

        cap = cv2.VideoCapture(str(video_path))
        if not cap.isOpened():
            raise RuntimeError(
                "Could not open this video. Try MP4/H.264, AVI, MOV, MKV, or WebM; codec support depends on OpenCV."
            )

        config = self.settings.get("video-analysis", {})
        sample_every = max(1, int(config.get("sample-every-n-frames", 12)))
        max_snapshots = max(1, int(config.get("max-evidence-snapshots", 12)))
        preview_every = max(1, int(config.get("preview-every-n-samples", 5)))

        fps = cap.get(cv2.CAP_PROP_FPS) or 0.0
        total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
        width = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH) or 0)
        height = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT) or 0)
        duration = total_frames / fps if fps else 0.0

        analyzed = 0
        frame_number = 0
        threat_events = []
        evidence = []
        label_counter: Counter = Counter()
        confidence_by_label = defaultdict(float)
        highest = {"label": "none", "confidence": 0.0, "severity": "none"}

        video_hash = self.forensics._sha256_file(video_path)

        while True:
            ret, frame = cap.read()
            if not ret:
                break
            if frame_number % sample_every != 0:
                frame_number += 1
                continue

            prediction = self.model.predict(frame)
            analyzed += 1
            video_time = frame_number / fps if fps else 0.0
            label = prediction.get("label", "unknown")
            confidence = float(prediction.get("confidence", 0.0))
            label_counter[label] += 1
            confidence_by_label[label] = max(confidence_by_label[label], confidence)

            if confidence > highest["confidence"]:
                highest = {
                    "label": label,
                    "confidence": confidence,
                    "severity": prediction.get("severity", "unknown"),
                }

            if prediction.get("threat"):
                event = {
                    "frame_number": int(frame_number),
                    "video_time_seconds": round(float(video_time), 3),
                    "label": label,
                    "confidence": round(confidence, 6),
                    "severity": prediction.get("severity", "unknown"),
                    "description": prediction.get("description", ""),
                    "top_matches": prediction.get("top_matches", []),
                }
                threat_events.append(event)
                if len(evidence) < max_snapshots:
                    evidence.append(
                        self.forensics.save_video_evidence_frame(
                            video_path.stem,
                            frame,
                            frame_number,
                            video_time,
                            prediction,
                        )
                    )

            if analyzed % preview_every == 0:
                self.video_queue.put(("preview", self._draw_overlay(frame.copy(), prediction)))
            if analyzed % 4 == 0:
                progress = f"Analyzed {analyzed} sampled frames"
                if total_frames:
                    progress += f" / about {max(1, total_frames // sample_every)}"
                progress += f" | threats: {len(threat_events)}"
                self.video_queue.put(("progress", progress))

            frame_number += 1

        cap.release()

        dominant_detection = "none"
        if threat_events:
            dominant_detection = Counter(event["label"] for event in threat_events).most_common(1)[0][0]
        elif label_counter:
            dominant_detection = label_counter.most_common(1)[0][0]

        detections_by_type = {
            label: {
                "sampled_frame_count": int(count),
                "highest_confidence": round(float(confidence_by_label[label]), 6),
            }
            for label, count in label_counter.most_common()
        }

        analysis_data = {
            "video_file": os.path.abspath(video_path),
            "video_sha256": video_hash,
            "video_format": video_path.suffix.lower(),
            "video_file_name": video_path.name,
            "frame_width": width,
            "frame_height": height,
            "fps": round(float(fps), 3),
            "total_frames": total_frames,
            "duration_seconds": round(float(duration), 3),
            "sample_every_n_frames": sample_every,
            "frames_analyzed": analyzed,
            "threat_detected": bool(threat_events),
            "threat_event_count": len(threat_events),
            "detected_threat_types": sorted({event["label"] for event in threat_events}),
            "first_threat_time_seconds": threat_events[0]["video_time_seconds"] if threat_events else None,
            "first_threat_frame_number": threat_events[0]["frame_number"] if threat_events else None,
            "type_of_violence_or_anomaly": dominant_detection,
            "dominant_detection": dominant_detection,
            "highest_confidence": round(float(highest["confidence"]), 6),
            "highest_confidence_label": highest["label"],
            "highest_confidence_severity": highest["severity"],
            "description": self._build_video_summary(threat_events, dominant_detection, analyzed),
            "summary": self._build_video_summary(threat_events, dominant_detection, analyzed),
            "detections_by_type": detections_by_type,
            "threat_events": threat_events,
            "evidence_snapshots": evidence,
            "evidence_snapshot_count": len(evidence),
            "evidence_folder": os.path.abspath(BASE_DIR / "MARK1_EVIDENCE"),
            "clip_backend": self.model.backend,
            "clip_model": self.model.model_name,
            "compute_device": self.model.device,
        }
        return self.forensics.generate_video_report(analysis_data)

    def _build_video_summary(self, threat_events: list[dict], dominant_detection: str, analyzed: int) -> str:
        if threat_events:
            first = threat_events[0]
            return (
                f"Potential anomaly detected. Dominant detection: {dominant_detection}. "
                f"First threat frame at {first['video_time_seconds']} seconds "
                f"with label {first['label']} and confidence {first['confidence']:.2%}. "
                f"Total sampled threat frames: {len(threat_events)} out of {analyzed}."
            )
        return f"No threat/anomaly labels crossed the configured threshold in {analyzed} sampled frames."

    def _handle_video_report(self, report: dict):
        threat = bool(report.get("threat_detected"))
        self.status_label.configure(
            text="VIDEO THREAT FOUND" if threat else "VIDEO NORMAL",
            style="ThreatStatus.TLabel" if threat else "SafeStatus.TLabel",
        )
        self.confidence_var.set(f"Video highest confidence: {float(report.get('highest_confidence', 0.0)):.2%}")
        self.subject_var.set(f"Frames analyzed: {report.get('frames_analyzed', 0)}")
        self.video_var.set(
            f"Video report saved: {report['report_id']}\n"
            f"{report['dominant_detection']} | snapshots: {report['evidence_snapshot_count']}\n"
            f"Hash: {report['report_sha256'][:18]}..."
        )
        self.report_var.set(
            f"{report['summary']}\nReport: {Path(report['report_location']).name}"
        )
        lines = []
        for label, details in list(report.get("detections_by_type", {}).items())[:5]:
            lines.append(f"{label}  {details['highest_confidence']:.2%}  frames:{details['sampled_frame_count']}")
        self.matches_text.configure(state="normal")
        self.matches_text.delete("1.0", "end")
        self.matches_text.insert("1.0", "\n".join(lines) or "No detections.")
        self.matches_text.configure(state="disabled")
        messagebox.showinfo("Video analysis complete", report["summary"])

    def open_folder(self, folder: Path):
        folder.mkdir(parents=True, exist_ok=True)
        os.startfile(folder)

    def _count_subjects(self, frame) -> int:
        gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
        faces = self.face_cascade.detectMultiScale(gray, 1.2, 7, minSize=(80, 80))
        profiles = self.profile_cascade.detectMultiScale(gray, 1.2, 7, minSize=(80, 80))
        targets = list(faces)
        for (px, py, pw, ph) in profiles:
            if not any(abs(px - fx) < 60 for (fx, fy, fw, fh) in faces):
                targets.append((px, py, pw, ph))
        return len(targets)

    def _normal_prediction(self) -> dict:
        return {
            "label": "normal behavior",
            "confidence": 0.0,
            "threat": False,
            "severity": "normal",
            "description": "Camera has not been analyzed yet.",
            "top_matches": [],
        }


class Mark1App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("MARK-1 Live Threat Detection Dashboard")
        self.geometry("1320x780")
        self.minsize(1120, 680)
        self.configure(bg="#0B1220")
        self._configure_styles()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.current_frame = None
        self.show_login()

    def _configure_styles(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(".", background="#0B1220", foreground="#E5E7EB", font=("Segoe UI", 10))
        style.configure("Title.TLabel", font=("Segoe UI", 24, "bold"), foreground="#F8FAFC")
        style.configure("Section.TLabel", font=("Segoe UI", 12, "bold"), foreground="#F8FAFC")
        style.configure("Muted.TLabel", foreground="#AAB4C5")
        style.configure("Error.TLabel", foreground="#F87171")
        style.configure("Metric.TLabel", foreground="#DDE5F0", font=("Segoe UI", 11))
        style.configure("Banner.TLabel", background="#172033", foreground="#E5E7EB")
        style.configure("Panel.TFrame", background="#111827")
        style.configure("Camera.TLabel", background="#05070D", foreground="#AAB4C5", font=("Segoe UI", 18))
        style.configure("SafeStatus.TLabel", background="#12351F", foreground="#34D399", font=("Segoe UI", 16, "bold"), padding=12)
        style.configure("ThreatStatus.TLabel", background="#3A1114", foreground="#F87171", font=("Segoe UI", 16, "bold"), padding=12)
        style.configure("WarnStatus.TLabel", background="#3B2D0C", foreground="#FBBF24", font=("Segoe UI", 16, "bold"), padding=12)
        style.configure("Accent.TButton", background="#2563EB", foreground="#FFFFFF", font=("Segoe UI", 10, "bold"))
        style.map("Accent.TButton", background=[("active", "#1D4ED8")])

    def show_login(self):
        self._replace_frame(LoginFrame(self, self.show_dashboard))

    def show_dashboard(self):
        self._replace_frame(DashboardFrame(self))

    def _replace_frame(self, frame: ttk.Frame):
        if self.current_frame is not None:
            if isinstance(self.current_frame, DashboardFrame):
                self.current_frame.stop_camera()
            self.current_frame.destroy()
        self.current_frame = frame
        self.current_frame.pack(fill="both", expand=True)

    def _on_close(self):
        if isinstance(self.current_frame, DashboardFrame):
            self.current_frame.stop_camera()
        self.destroy()


if __name__ == "__main__":
    app = Mark1App()
    app.mainloop()

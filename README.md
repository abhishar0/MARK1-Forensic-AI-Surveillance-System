# MARK1-Forensic-AI-Surveillance-System

AI-powered real-time CCTV surveillance and forensic evidence generation framework using OpenCLIP, Python, and OpenCV.

---

# Overview

MARK-1 is a hybrid AI surveillance and forensic analysis framework developed as part of M.Sc. Forensic Science research.

The system combines:

* Real-time CCTV/video monitoring
* Zero-shot AI threat classification
* Behavioral anomaly detection
* Temporal threat validation
* Automated forensic evidence generation
* SHA-256 integrity hashing
* Incident archival workflows

MARK-1 was designed to bridge the gap between AI-based surveillance detection and practical forensic evidence preservation.

---

# Key Features

* Real-time webcam surveillance dashboard
* Uploaded video analysis
* OpenCLIP zero-shot threat detection
* Violence and anomaly recognition
* Temporal persistence validation
* Automated forensic reporting
* SHA-256 evidence integrity hashing
* JSON and CSV evidence indexing
* CPU/GPU runtime support
* Operator-friendly dashboard interface

---

# Detection Categories

MARK-1 supports configurable detection prompts including:

* Fighting
* Scuffling
* Knife detection
* Firearms detection
* Suspicious behavior
* Face concealment
* Fence climbing
* Forced entry
* Falling/collapse detection
* Explosion/fire/smoke
* Crowd panic
* Vehicle crash
* Abandoned backpack
* Injured person

The system uses zero-shot prompt matching, allowing new threat categories to be added without retraining the model.

---

# Dashboard Screenshots

## Main Dashboard

![Dashboard](ASSETS/dashboar_screensh0t.png)

---

## Threat Detection

![Detection](ASSETS/sample_detection_screenshot.png)

---

## Forensic Evidence Report

![Forensic Report](ASSETS/sample_report_screenshot.png)

---

# System Architecture

MARK-1 follows a modular architecture:

1. Video/Webcam Input
2. OpenCV Frame Processing
3. OpenCLIP Zero-Shot Inference
4. Temporal Threat Validation
5. Forensic Evidence Generation
6. JSON/CSV Report Archival
7. SHA-256 Integrity Hashing

---

# Technologies Used

* Python
* OpenCV
* OpenCLIP
* PyTorch
* Pillow
* Tkinter
* YAML
* NumPy

---

# Installation

## Clone Repository

```bash
git clone https://github.com/abhishar0/MARK1-Forensic-AI-Surveillance-System.git
cd MARK1-Forensic-AI-Surveillance-System
```

## Install Requirements

```bash
pip install -r requirements.txt
```

## Run Dashboard

```bash
python mark1_dashboard.py
```

---

# Login Credentials

```text
Admin ID: abhishar
Password: admin123
```

---

# Forensic Features

MARK-1 automatically generates:

* Timestamped evidence snapshots
* Structured JSON forensic reports
* CSV evidence indexes
* SHA-256 integrity hashes
* Video analysis reports

Generated evidence supports forensic traceability and integrity verification workflows.

---

# Research Foundation

This project was developed as part of:
**M.Sc. Forensic Science Dissertation Research**

Title:

> MARK-1: An Integrated Deep Learning Framework for Real-Time Violence Detection and Behavioral Analytics in Automated CCTV Surveillance

---

# Thesis & Presentation

* Thesis PDF available in `/THESIS`
* Presentation available in `/PRESENTATION`

---

# Future Improvements

Planned future upgrades include:

* RTSP/IP camera support
* YOLOv8 integration
* Multi-camera monitoring
* Splunk/SIEM integration
* Cloud deployment
* Threat timeline analysis
* Email/SMS alerting
* Docker deployment
* REST API support

---

# Disclaimer

MARK-1 is an operator-assist surveillance framework.

AI-generated detections should always be reviewed by a trained human operator before operational or legal action is taken.

---

# Author

**Abhishar Mondal**
M.Sc. Forensic Science
Cybersecurity | AI Surveillance | Digital Forensics | SOC

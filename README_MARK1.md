# MARK-1 Live Threat Detection Dashboard

## Run

Double-click `run_mark1_dashboard.bat`, or run:

```powershell
python mark1_dashboard.py
```

Login:

- Admin ID: `abhishar`
- Password: `admin123`

## What It Does

- Opens your webcam and analyzes live frames with a CLIP model.
- Shows green text for normal or observe-only detections.
- Shows red text for possible threats that need human review.
- Displays top CLIP matches and confidence values.
- Lets you choose a video clip for offline analysis.
- Supports common video containers such as MP4, AVI, MOV, MKV, WebM, M4V, WMV, MPEG, MPG, FLV, and TS when OpenCV has the needed codec.
- Saves threat snapshots in `MARK1_EVIDENCE`.
- Saves JSON reports and a CSV report index in `MARK1_REPORTS`.
- Saves video analysis reports and a CSV video index in `MARK1_VIDEO ANALYSIS REPORT`.
- Adds SHA-256 hashes for each snapshot and report.

## Video Analysis

After login, click `Analyze Video`, choose a clip, and wait for the report. Mark-1 samples frames from the video, runs the same CLIP detector, saves evidence frames for detected threats, and writes a `VIDEO_ANALYSIS_*.json` report in `MARK1_VIDEO ANALYSIS REPORT`.

## Notes

The system is an operator-assist dashboard. CLIP is a zero-shot visual model, so detections should be reviewed by a human before taking action.

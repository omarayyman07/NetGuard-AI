# NetGuard AI

## Intelligent Network Anomaly Detection & Monitoring Platform

NetGuard AI is a network monitoring platform that analyzes network traffic and identifies abnormal behavior using statistical anomaly detection.

The system processes network traffic features, calculates an anomaly score, classifies traffic by risk level, and exposes the results through a FastAPI backend and interactive monitoring dashboard.

---

## Features

- Network traffic anomaly detection
- Statistical anomaly scoring
- Automated risk classification
- FastAPI REST API
- Interactive monitoring dashboard
- Traffic analysis visualization
- Risk distribution visualization
- Security event table
- Real-time API-driven dashboard
- Synthetic network traffic generation for testing

---

## Architecture

```text
Network Traffic
      │
      ▼
Traffic Feature Extraction
      │
      ▼
Anomaly Detection Engine
      │
      ▼
Robust Statistical Scoring
      │
      ├───────────────┐
      ▼               ▼
 Normal Traffic    Anomalous Traffic
                      │
                      ▼
                Risk Classification
                LOW / MEDIUM / HIGH
                      │
                      ▼
                 FastAPI Backend
                      │
                      ▼
              Monitoring Dashboard
# 🛡️ NetGuard AI

### Intelligent Network Anomaly Detection & Monitoring Platform

NetGuard AI is a real-time network monitoring and anomaly detection platform designed to analyze network traffic, identify unusual behavior, calculate anomaly scores, classify security risks, and display the results through a live web dashboard.

The system continuously processes network traffic, evaluates behavioral patterns, records detection results, and provides a visual overview of network activity and potential security events.

---

## 🚀 Features

- 🔴 **Real-time network traffic monitoring**
- 🤖 **AI-based anomaly detection**
- 📊 **Live anomaly score visualization**
- 🛡️ **Security risk classification**
  - LOW
  - MEDIUM
  - HIGH
- 📈 **Network traffic analysis**
- 🚨 **Security event detection**
- 🧠 **Anomaly feature analysis**
- 🔄 **Automatic dashboard updates**
- 📝 **Detection logging**
- 🌐 **Interactive web dashboard**
- 💻 **Local network traffic capture**

The dashboard continuously refreshes its data and polls for new traffic events, allowing newly detected events to appear without manually refreshing the page.

---

## 🏗️ System Architecture

```text
                    ┌─────────────────────┐
                    │   Network Traffic   │
                    │       Source        │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │   Packet Capture    │
                    │   & Data Collection │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │ Traffic Analysis &  │
                    │ Feature Extraction  │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │ Anomaly Detection   │
                    │      Engine         │
                    └──────────┬──────────┘
                               │
                 ┌─────────────┴─────────────┐
                 ▼                           ▼
        ┌─────────────────┐        ┌─────────────────┐
        │ Detection Log   │        │ Risk Assessment │
        │     (CSV)       │        │ LOW/MED/HIGH    │
        └────────┬────────┘        └────────┬────────┘
                 │                          │
                 └────────────┬─────────────┘
                              ▼
                    ┌─────────────────────┐
                    │   Web Dashboard     │
                    │   Live Monitoring   │
                    └─────────────────────┘

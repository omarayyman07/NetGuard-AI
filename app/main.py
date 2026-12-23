from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware

from app.detector import (
    generate_demo_traffic,
    detect_anomalies,
    generate_live_record,
    detect_live_record
)

from app.analyzer import analyze_results


app = FastAPI(
    title="NetGuard AI",
    description="Intelligent Network Anomaly Detection & Monitoring Platform",
    version="1.0.0"
)


# Allow the dashboard to communicate with the API
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================
# INITIAL DEMO DATASET
# ============================================================

traffic = generate_demo_traffic(1000)

# Analyze the initial dataset
results = detect_anomalies(traffic)

analysis = analyze_results(results)

# Live records are scored against normal traffic only
baseline = results[results["status"] == "NORMAL"]


# ============================================================
# HOME
# ============================================================

@app.get("/")
def home():

    return FileResponse(
        "static/index.html"
    )


# ============================================================
# SUMMARY
# ============================================================

@app.get("/api/summary")
def summary():

    total = len(results)

    anomalies = int(
        (results["status"] == "ANOMALY").sum()
    )

    normal = total - anomalies

    high = int(
        (results["risk"] == "HIGH").sum()
    )

    medium = int(
        (results["risk"] == "MEDIUM").sum()
    )

    low = int(
        (results["risk"] == "LOW").sum()
    )

    anomaly_rate = round(
        (anomalies / total) * 100,
        2
    )

    return {

        "total_traffic": total,

        "normal_traffic": normal,

        "anomalies": anomalies,

        "anomaly_rate": anomaly_rate,

        "risk": {

            "high": high,

            "medium": medium,

            "low": low

        }

    }


# ============================================================
# ALL TRAFFIC
# ============================================================

@app.get("/api/traffic")
def traffic_data():

    data = results.copy()

    # Convert NumPy/Pandas values into JSON-compatible values
    data = data.round(3)

    return data.to_dict(
        orient="records"
    )


# ============================================================
# DETECTED ANOMALIES
# ============================================================

@app.get("/api/anomalies")
def anomalies():

    detected = results[
        results["status"] == "ANOMALY"
    ].copy()

    detected = detected.sort_values(
        "anomaly_score",
        ascending=False
    )

    detected = detected.round(3)

    return detected.to_dict(
        orient="records"
    )


# ============================================================
# AI ANALYSIS
# ============================================================

@app.get("/api/analysis")
def analysis_report():

    return analysis


# ============================================================
# LIVE TRAFFIC
# ============================================================

@app.get("/api/live")
def live_traffic():

    # Generate one new simulated network record
    live_record = generate_live_record()

    # Run the new traffic through NetGuard AI
    live_result = detect_live_record(
        live_record,
        baseline
    )

    # Convert values into JSON-compatible values
    live_result = live_result.round(3)

    return live_result.to_dict(
        orient="records"
    )[0]


# ============================================================
# HEALTH CHECK
# ============================================================

@app.get("/api/health")
def health():

    return {

        "status": "online",

        "service": "NetGuard AI",

        "engine": "Anomaly Detection Engine"

    }
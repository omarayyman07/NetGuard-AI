import pandas as pd


def analyze_results(results):
    """Generate high-level security insights from detected traffic."""

    total = len(results)

    anomalies = results[
        results["status"] == "ANOMALY"
    ]

    anomaly_count = len(anomalies)

    anomaly_rate = (
        (anomaly_count / total) * 100
        if total > 0
        else 0
    )

    risk_counts = (
        results["risk"]
        .value_counts()
        .to_dict()
    )

    # Find the most severe event
    if anomaly_count > 0:
        highest_risk_event = anomalies.loc[
            anomalies["anomaly_score"].idxmax()
        ]

        highest_score = float(
            highest_risk_event["anomaly_score"]
        )

    else:
        highest_score = 0

    # Determine which network feature has the largest
    # average deviation in anomalous traffic.
    features = [
        "duration",
        "src_bytes",
        "dst_bytes",
        "packet_count",
        "failed_connections",
    ]

    feature_deviation = {}

    for feature in features:

        normal_mean = results.loc[
            results["status"] == "NORMAL",
            feature
        ].mean()

        anomaly_mean = results.loc[
            results["status"] == "ANOMALY",
            feature
        ].mean()

        if normal_mean != 0:
            deviation = abs(
                (anomaly_mean - normal_mean)
                / normal_mean
            ) * 100
        else:
            deviation = 0

        feature_deviation[feature] = round(
            float(deviation),
            2
        )

    strongest_feature = max(
        feature_deviation,
        key=feature_deviation.get
    )

    return {
        "total_records": total,
        "anomalies": anomaly_count,
        "anomaly_rate": round(
            anomaly_rate,
            2
        ),
        "risk_distribution": {
            "low": int(
                risk_counts.get("LOW", 0)
            ),
            "medium": int(
                risk_counts.get("MEDIUM", 0)
            ),
            "high": int(
                risk_counts.get("HIGH", 0)
            ),
        },
        "highest_anomaly_score": round(
            highest_score,
            2
        ),
        "strongest_anomaly_feature":
            strongest_feature,
        "feature_deviation":
            feature_deviation,
    }
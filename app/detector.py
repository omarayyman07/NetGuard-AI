import numpy as np
import pandas as pd


FEATURES = [
    "duration",
    "src_bytes",
    "dst_bytes",
    "packet_count",
    "failed_connections",
]


# ============================================================
# DEMO DATA GENERATOR
# ============================================================

def generate_demo_traffic(n_samples=1000):

    rng = np.random.default_rng(42)

    data = pd.DataFrame({
        "duration": rng.exponential(2, n_samples),
        "src_bytes": rng.lognormal(7, 1.2, n_samples),
        "dst_bytes": rng.lognormal(8, 1.3, n_samples),
        "packet_count": rng.poisson(35, n_samples),
        "failed_connections": rng.poisson(1, n_samples),
    })

    anomaly_count = max(10, n_samples // 20)

    indices = rng.choice(
        n_samples,
        anomaly_count,
        replace=False
    )

    data.loc[indices, "duration"] *= 8
    data.loc[indices, "src_bytes"] *= 15
    data.loc[indices, "packet_count"] *= 10
    data.loc[indices, "failed_connections"] += 15

    return data


# ============================================================
# FEATURE SCORE
# ============================================================

def calculate_feature_score(live_value, baseline_values):
    """
    Calculate a robust anomaly score for one feature.

    Uses MAD when possible.

    If MAD is zero, a safe fallback scale is used so that
    zero-variance features do not create enormous scores.
    """

    baseline_values = np.asarray(
        baseline_values,
        dtype=float
    )

    median = float(
        np.median(baseline_values)
    )

    mad = float(
        np.median(
            np.abs(
                baseline_values - median
            )
        )
    )

    # --------------------------------------------------------
    # Normal case
    # --------------------------------------------------------

    if mad > 1e-9:

        return abs(
            0.6745 *
            (live_value - median) /
            mad
        )

    # --------------------------------------------------------
    # Zero-MAD case
    # --------------------------------------------------------
    #
    # This commonly happens with failed_connections when
    # almost every baseline window has value 0.
    #
    # Do NOT divide by a tiny number.
    # --------------------------------------------------------

    q1 = float(
        np.percentile(
            baseline_values,
            25
        )
    )

    q3 = float(
        np.percentile(
            baseline_values,
            75
        )
    )

    iqr = q3 - q1

    if iqr > 1e-9:

        scale = iqr / 1.349

        return abs(
            0.6745 *
            (live_value - median) /
            scale
        )

    # --------------------------------------------------------
    # Completely constant baseline
    # --------------------------------------------------------

    if live_value == median:

        return 0.0

    # For a feature such as failed_connections where the
    # normal baseline is exactly zero, use a controlled
    # penalty rather than an infinite-looking score.
    #
    # 1 failed connection = mild deviation
    # 2-4 = increasingly suspicious
    # 5+ = strong anomaly
    # --------------------------------------------------------

    difference = abs(
        live_value - median
    )

    if median == 0:

        if difference <= 1:
            return 1.0

        if difference <= 4:
            return 2.5

        if difference <= 9:
            return 5.0

        return 8.0

    # Generic fallback for other constant features

    scale = max(
        abs(median) * 0.1,
        1.0
    )

    return abs(
        live_value - median
    ) / scale


# ============================================================
# BATCH ANOMALY DETECTION
# ============================================================

def detect_anomalies(data):

    result = data.copy()

    scores = []

    for feature in FEATURES:

        values = result[
            feature
        ].to_numpy(
            dtype=float
        )

        feature_scores = []

        for i in range(
            len(values)
        ):

            other_values = np.delete(
                values,
                i
            )

            score = calculate_feature_score(
                values[i],
                other_values
            )

            feature_scores.append(
                score
            )

        scores.append(
            np.array(
                feature_scores
            )
        )

    combined_score = np.mean(
        np.vstack(scores),
        axis=0
    )

    result["anomaly_score"] = combined_score

    result["status"] = np.where(
        result["anomaly_score"] >= 3.5,
        "ANOMALY",
        "NORMAL"
    )

    result["risk"] = np.select(
        [
            result["anomaly_score"] >= 7,
            result["anomaly_score"] >= 3.5,
        ],
        [
            "HIGH",
            "MEDIUM",
        ],
        default="LOW"
    )

    return result


# ============================================================
# LIVE TRAFFIC SIMULATION
# ============================================================

_live_rng = np.random.default_rng()


def generate_live_record():

    is_anomaly = (
        _live_rng.random() < 0.12
    )

    if not is_anomaly:

        record = {
            "duration":
                _live_rng.exponential(2),

            "src_bytes":
                _live_rng.lognormal(
                    7,
                    1.2
                ),

            "dst_bytes":
                _live_rng.lognormal(
                    8,
                    1.3
                ),

            "packet_count":
                _live_rng.poisson(35),

            "failed_connections":
                _live_rng.poisson(1),
        }

    else:

        record = {
            "duration":
                _live_rng.exponential(2) * 8,

            "src_bytes":
                _live_rng.lognormal(
                    7,
                    1.2
                ) * 15,

            "dst_bytes":
                _live_rng.lognormal(
                    8,
                    1.3
                ),

            "packet_count":
                _live_rng.poisson(35) * 10,

            "failed_connections":
                _live_rng.poisson(1) + 15,
        }

    return pd.DataFrame(
        [record]
    )


# ============================================================
# LIVE DETECTION
# ============================================================

def detect_live_record(
    record,
    baseline
):
    """
    Analyze one live traffic window against
    the learned baseline.

    The live record is NOT added to the baseline.
    """

    result = record.copy()

    scores = []

    for feature in FEATURES:

        baseline_values = baseline[
            feature
        ].to_numpy(
            dtype=float
        )

        live_value = float(
            record[
                feature
            ].iloc[0]
        )

        score = calculate_feature_score(
            live_value,
            baseline_values
        )

        scores.append(
            score
        )

    combined_score = float(
        np.mean(scores)
    )

    result[
        "anomaly_score"
    ] = combined_score

    if combined_score >= 7:

        result["status"] = "ANOMALY"
        result["risk"] = "HIGH"

    elif combined_score >= 3.5:

        result["status"] = "ANOMALY"
        result["risk"] = "MEDIUM"

    else:

        result["status"] = "NORMAL"
        result["risk"] = "LOW"

    return result


# ============================================================
# TESTING
# ============================================================

if __name__ == "__main__":

    print()
    print("===================================")
    print("        NETGUARD AI ENGINE")
    print("===================================")

    traffic = generate_demo_traffic(
        1000
    )

    results = detect_anomalies(
        traffic
    )

    print()

    print(
        f"Traffic records analyzed: "
        f"{len(results)}"
    )

    print(
        f"Anomalies detected: "
        f"{(
            results['status'] == 'ANOMALY'
        ).sum()}"
    )

    print()

    print("Risk distribution:")

    print(
        results["risk"]
        .value_counts()
        .to_string()
    )

    print()

    print("Sample detections:")

    print(
        results[
            FEATURES +
            [
                "anomaly_score",
                "status",
                "risk"
            ]
        ]
        .head(10)
        .to_string(
            index=False
        )
    )
import streamlit as st
import pandas as pd
import os
import time


# ============================================================
# CONFIGURATION
# ============================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(
        os.path.abspath(__file__)
    )
)

LOG_FILE = os.path.join(
    BASE_DIR,
    "detection_log.csv"
)

REFRESH_SECONDS = 3


# ============================================================
# PAGE CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="NetGuard AI",
    page_icon="🛡️",
    layout="wide"
)


# ============================================================
# CUSTOM CSS
# ============================================================

st.markdown(
    """
    <style>

    .main-title {
        font-size: 2.2rem;
        font-weight: 700;
        margin-bottom: 0;
    }

    .subtitle {
        color: #9aa4b2;
        font-size: 0.9rem;
        margin-top: 0;
    }

    .live {
        color: #00ff88;
        font-weight: bold;
    }

    </style>
    """,
    unsafe_allow_html=True
)


# ============================================================
# LOAD DETECTION LOG
# ============================================================

def load_detection_log():

    if not os.path.exists(LOG_FILE):
        return pd.DataFrame()

    try:

        df = pd.read_csv(LOG_FILE)

    except Exception:
        return pd.DataFrame()

    if df.empty:
        return df

    # --------------------------------------------------------
    # Timestamp
    # --------------------------------------------------------

    if "timestamp" in df.columns:

        df["timestamp"] = pd.to_datetime(
            df["timestamp"],
            errors="coerce"
        )

    # --------------------------------------------------------
    # Numeric columns
    # --------------------------------------------------------

    numeric_columns = [
        "duration",
        "src_bytes",
        "dst_bytes",
        "packet_count",
        "failed_connections",
        "anomaly_score"
    ]

    for column in numeric_columns:

        if column in df.columns:

            df[column] = pd.to_numeric(
                df[column],
                errors="coerce"
            )

    # --------------------------------------------------------
    # Sort chronologically
    # --------------------------------------------------------

    if "timestamp" in df.columns:

        df = df.sort_values(
            by="timestamp"
        )

    return df.reset_index(drop=True)


# ============================================================
# LIVE DASHBOARD
# ============================================================

@st.fragment(run_every=REFRESH_SECONDS)
def realtime_dashboard():

    # ========================================================
    # LOAD FRESH DATA EVERY REFRESH
    # ========================================================

    df = load_detection_log()

    # ========================================================
    # HEADER
    # ========================================================

    st.markdown(
        '<div class="main-title">🛡️ NetGuard AI</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<div class="subtitle">'
        'Intelligent Network Anomaly Detection & Monitoring Platform'
        '</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        f'<p class="live">● LIVE MONITORING — '
        f'Auto-refreshing every {REFRESH_SECONDS} seconds</p>',
        unsafe_allow_html=True
    )

    # ========================================================
    # FILE STATUS
    # ========================================================

    if os.path.exists(LOG_FILE):

        modified_time = os.path.getmtime(LOG_FILE)

        modified_time = time.strftime(
            "%Y-%m-%d %H:%M:%S",
            time.localtime(modified_time)
        )

        st.caption(
            f"Detection log: {LOG_FILE} | "
            f"Last file update: {modified_time}"
        )

    else:

        st.error(
            f"Detection log not found:\n\n{LOG_FILE}"
        )

        st.info(
            "Start packet capture first:"
        )

        st.code(
            "python -m app.packet_capture",
            language="powershell"
        )

        return

    st.divider()

    # ========================================================
    # EMPTY LOG
    # ========================================================

    if df.empty:

        st.warning(
            "The detection log exists, but contains no detection records yet."
        )

        st.info(
            "Keep packet capture running and wait for the first live detection."
        )

        return

    # ========================================================
    # VALID DATA
    # ========================================================

    required_columns = [
        "anomaly_score",
        "status",
        "risk"
    ]

    missing_columns = [
        column
        for column in required_columns
        if column not in df.columns
    ]

    if missing_columns:

        st.error(
            f"Missing columns in detection_log.csv: "
            f"{', '.join(missing_columns)}"
        )

        return

    df = df.dropna(
        subset=[
            "anomaly_score",
            "status",
            "risk"
        ]
    )

    if df.empty:

        st.warning(
            "Waiting for valid detection records..."
        )

        return

    # ========================================================
    # SUMMARY
    # ========================================================

    total_events = len(df)

    anomalies = (
        df["status"]
        .astype(str)
        .str.upper()
        .eq("ANOMALY")
        .sum()
    )

    normal_events = (
        df["status"]
        .astype(str)
        .str.upper()
        .eq("NORMAL")
        .sum()
    )

    high_risk = (
        df["risk"]
        .astype(str)
        .str.upper()
        .eq("HIGH")
        .sum()
    )

    # ========================================================
    # METRICS
    # ========================================================

    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric(
            "Traffic Windows",
            total_events
        )

    with col2:
        st.metric(
            "Normal",
            normal_events
        )

    with col3:
        st.metric(
            "Anomalies",
            anomalies
        )

    with col4:
        st.metric(
            "High Risk",
            high_risk
        )

    st.divider()

    # ========================================================
    # CURRENT NETWORK STATUS
    # ========================================================

    st.subheader(
        "Current Network Status"
    )

    latest = df.iloc[-1]

    latest_status = str(
        latest["status"]
    ).upper()

    latest_risk = str(
        latest["risk"]
    ).upper()

    latest_score = float(
        latest["anomaly_score"]
    )

    if latest_status == "ANOMALY":

        if latest_risk == "HIGH":

            st.error(
                f"🚨 HIGH RISK ANOMALY DETECTED\n\n"
                f"Anomaly Score: {latest_score:.4f}"
            )

        elif latest_risk == "MEDIUM":

            st.warning(
                f"⚠️ MEDIUM RISK ANOMALY DETECTED\n\n"
                f"Anomaly Score: {latest_score:.4f}"
            )

        else:

            st.warning(
                f"⚠️ ANOMALOUS TRAFFIC DETECTED\n\n"
                f"Anomaly Score: {latest_score:.4f}"
            )

    else:

        st.success(
            f"✓ Network behavior appears normal\n\n"
            f"Anomaly Score: {latest_score:.4f}"
        )

    # ========================================================
    # LAST DETECTION
    # ========================================================

    if "timestamp" in df.columns:

        latest_time = latest["timestamp"]

        if pd.notna(latest_time):

            st.caption(
                "Last detection: "
                f"{latest_time.strftime('%Y-%m-%d %H:%M:%S')}"
            )

    st.divider()

    # ========================================================
    # ANOMALY SCORE OVER TIME
    # ========================================================

    st.subheader(
        "Anomaly Score Over Time"
    )

    if "timestamp" in df.columns:

        anomaly_data = df[
            [
                "timestamp",
                "anomaly_score"
            ]
        ].copy()

        anomaly_data = anomaly_data.set_index(
            "timestamp"
        )

    else:

        anomaly_data = df[
            ["anomaly_score"]
        ].copy()

    st.line_chart(
        anomaly_data,
        use_container_width=True
    )

    # ========================================================
    # NETWORK TRAFFIC
    # ========================================================

    st.subheader(
        "Network Traffic"
    )

    traffic_columns = [
        "src_bytes",
        "dst_bytes"
    ]

    available_columns = [
        column
        for column in traffic_columns
        if column in df.columns
    ]

    if available_columns:

        if "timestamp" in df.columns:

            traffic_data = df[
                ["timestamp"] + available_columns
            ].copy()

            traffic_data = traffic_data.set_index(
                "timestamp"
            )

        else:

            traffic_data = df[
                available_columns
            ].copy()

        st.line_chart(
            traffic_data,
            use_container_width=True
        )

    # ========================================================
    # PACKET COUNT
    # ========================================================

    if "packet_count" in df.columns:

        st.subheader(
            "Packet Count"
        )

        if "timestamp" in df.columns:

            packet_data = df[
                [
                    "timestamp",
                    "packet_count"
                ]
            ].copy()

            packet_data = packet_data.set_index(
                "timestamp"
            )

        else:

            packet_data = df[
                ["packet_count"]
            ].copy()

        st.line_chart(
            packet_data,
            use_container_width=True
        )

    # ========================================================
    # SECURITY EVENTS
    # ========================================================

    st.subheader(
        "Security Events"
    )

    anomaly_df = df[
        df["status"]
        .astype(str)
        .str.upper()
        .eq("ANOMALY")
    ].copy()

    if anomaly_df.empty:

        st.info(
            "No security events detected."
        )

    else:

        display_columns = [
            "timestamp",
            "duration",
            "src_bytes",
            "dst_bytes",
            "packet_count",
            "failed_connections",
            "anomaly_score",
            "status",
            "risk"
        ]

        display_columns = [
            column
            for column in display_columns
            if column in anomaly_df.columns
        ]

        st.dataframe(
            anomaly_df[
                display_columns
            ].sort_values(
                by="timestamp",
                ascending=False
            ),
            use_container_width=True,
            hide_index=True
        )

    # ========================================================
    # COMPLETE DETECTION LOG
    # ========================================================

    st.subheader(
        "Detection Log"
    )

    display_df = df.copy()

    if "timestamp" in display_df.columns:

        display_df = display_df.sort_values(
            by="timestamp",
            ascending=False
        )

    st.dataframe(
        display_df,
        use_container_width=True,
        hide_index=True
    )

    # ========================================================
    # LIVE REFRESH INDICATOR
    # ========================================================

    st.caption(
        f"Dashboard refreshed: "
        f"{time.strftime('%Y-%m-%d %H:%M:%S')}"
    )

    st.divider()

    st.caption(
        "NetGuard AI • Real-Time Network Anomaly Detection "
        "and Monitoring Platform"
    )


# ============================================================
# START DASHBOARD
# ============================================================

realtime_dashboard()
from scapy.all import sniff, IP, TCP, UDP

import pandas as pd
import time
from datetime import datetime
from pathlib import Path

from app.detector import detect_live_record


# ============================================================
# CONFIGURATION
# ============================================================

CAPTURE_WINDOW = 10
BASELINE_WINDOWS = 10

LOCAL_IP = "192.168.1.7"

LOG_FILE = Path("detection_log.csv")


# ============================================================
# PACKET STORAGE
# ============================================================

packets = []


# ============================================================
# PACKET CALLBACK
# ============================================================

def packet_received(packet):

    if IP not in packet:
        return

    packets.append(packet)


# ============================================================
# BUILD TRAFFIC RECORD
# ============================================================

def build_traffic_record(packet_list):

    if not packet_list:
        return None

    start_time = None
    end_time = None

    src_bytes = 0
    dst_bytes = 0

    packet_count = 0
    failed_connections = 0

    for packet in packet_list:

        if IP not in packet:
            continue

        packet_count += 1

        timestamp = float(packet.time)

        if start_time is None:
            start_time = timestamp

        end_time = timestamp

        # ----------------------------------------------------
        # Count payload bytes
        # ----------------------------------------------------

        payload_size = 0

        if TCP in packet:

            payload_size = len(
                bytes(packet[TCP].payload)
            )

        elif UDP in packet:

            payload_size = len(
                bytes(packet[UDP].payload)
            )

        # ----------------------------------------------------
        # Determine traffic direction
        # ----------------------------------------------------

        if packet[IP].src == LOCAL_IP:

            src_bytes += payload_size

        else:

            dst_bytes += payload_size

        # ----------------------------------------------------
        # Failed TCP connection indicator
        # ----------------------------------------------------

        if TCP in packet:

            flags = packet[TCP].flags

            if "R" in flags:

                failed_connections += 1

    # --------------------------------------------------------
    # Make sure usable packets were found
    # --------------------------------------------------------

    if packet_count == 0:

        return None

    # --------------------------------------------------------
    # Calculate duration
    # --------------------------------------------------------

    duration = max(
        end_time - start_time,
        0.001
    )

    # --------------------------------------------------------
    # Build traffic record
    # --------------------------------------------------------

    record = {

        "duration": duration,

        "src_bytes": src_bytes,

        "dst_bytes": dst_bytes,

        "packet_count": packet_count,

        "failed_connections": failed_connections

    }

    return pd.DataFrame([record])


# ============================================================
# CAPTURE ONE TRAFFIC WINDOW
# ============================================================

def capture_window():

    packets.clear()

    print()
    print("-----------------------------------")
    print("Collecting packets...")

    start = time.time()

    sniff(
        prn=packet_received,
        store=False,
        timeout=CAPTURE_WINDOW
    )

    elapsed = time.time() - start

    print(
        f"Captured {len(packets)} packets "
        f"in {elapsed:.2f} seconds"
    )

    record = build_traffic_record(
        packets
    )

    return record


# ============================================================
# CREATE DETECTION LOG
# ============================================================

def initialize_log():

    columns = [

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

    if not LOG_FILE.exists():

        pd.DataFrame(
            columns=columns
        ).to_csv(
            LOG_FILE,
            index=False
        )


# ============================================================
# SAVE LIVE DETECTION
# ============================================================

def log_detection(result):

    if result is None:
        return

    row = result.iloc[0].copy()

    log_row = {

        "timestamp": datetime.now().isoformat(
            timespec="seconds"
        ),

        "duration": row["duration"],

        "src_bytes": row["src_bytes"],

        "dst_bytes": row["dst_bytes"],

        "packet_count": row["packet_count"],

        "failed_connections": row[
            "failed_connections"
        ],

        "anomaly_score": row[
            "anomaly_score"
        ],

        "status": row["status"],

        "risk": row["risk"]

    }

    pd.DataFrame(
        [log_row]
    ).to_csv(
        LOG_FILE,
        mode="a",
        header=False,
        index=False
    )


# ============================================================
# PRINT TRAFFIC FEATURES
# ============================================================

def print_traffic_features(record):

    print()
    print("Traffic features:")

    print(
        record.to_string(
            index=False
        )
    )


# ============================================================
# PRINT DETECTION RESULT
# ============================================================

def print_detection_result(result):

    print()
    print("NETGUARD AI RESULT:")

    print(
        result[
            [
                "anomaly_score",
                "status",
                "risk"
            ]
        ].to_string(
            index=False
        )
    )

    status = str(
        result.iloc[0]["status"]
    )

    risk = str(
        result.iloc[0]["risk"]
    )

    print()

    # --------------------------------------------------------
    # Normal traffic
    # --------------------------------------------------------

    if status == "NORMAL":

        print(
            "✓ Network behavior appears normal."
        )

    # --------------------------------------------------------
    # Anomaly detected
    # --------------------------------------------------------

    else:

        print(
            "⚠️ SECURITY EVENT DETECTED"
        )

        print(
            f"Risk level: {risk}"
        )


# ============================================================
# MAIN PROGRAM
# ============================================================

print("===================================")
print("      NETGUARD AI REAL TRAFFIC")
print("===================================")
print()

print(
    "NetGuard AI is learning your normal "
    "network behavior."
)

print(
    f"Baseline collection: "
    f"{BASELINE_WINDOWS} windows"
)

print(
    f"Each window: "
    f"{CAPTURE_WINDOW} seconds"
)

print()

print("IMPORTANT:")
print(
    "Use your computer normally during "
    "baseline collection."
)

print(
    "Do NOT intentionally generate "
    "unusual traffic."
)

print()


# ============================================================
# INITIALIZE LOG
# ============================================================

initialize_log()


# ============================================================
# BASELINE COLLECTION
# ============================================================

baseline_records = []


try:

    for i in range(BASELINE_WINDOWS):

        print()
        print(
            f"BASELINE WINDOW "
            f"{i + 1}/{BASELINE_WINDOWS}"
        )

        record = capture_window()

        if record is None:

            print(
                "No usable IP traffic detected."
            )

            continue

        print_traffic_features(
            record
        )

        # ----------------------------------------------------
        # IMPORTANT:
        # Baseline is ONLY used to learn normal behavior.
        #
        # We DO NOT run anomaly detection on baseline rows.
        # ----------------------------------------------------

        baseline_records.append(
            record.iloc[0].to_dict()
        )


    # ========================================================
    # CHECK BASELINE
    # ========================================================

    if len(baseline_records) < 3:

        print()
        print("===================================")
        print("      BASELINE FAILED")
        print("===================================")
        print()

        print(
            "Not enough usable traffic windows "
            "were collected."
        )

        print(
            "Please run the program again."
        )

        raise SystemExit


    # ========================================================
    # BUILD BASELINE DATAFRAME
    # ========================================================

    baseline = pd.DataFrame(
        baseline_records
    )


    # ========================================================
    # BASELINE LEARNED
    # ========================================================

    print()
    print("===================================")
    print("      BASELINE LEARNED")
    print("===================================")
    print()

    print(
        baseline.to_string(
            index=False
        )
    )

    # --------------------------------------------------------
    # Show statistics only.
    #
    # We deliberately DO NOT calculate anomaly scores here.
    # --------------------------------------------------------

    print()
    print("Baseline statistics:")

    print(
        baseline.describe().to_string()
    )


    # ========================================================
    # LIVE DETECTION
    # ========================================================

    print()
    print("===================================")
    print("      LIVE DETECTION ACTIVE")
    print("===================================")
    print()

    print(
        "NetGuard AI is now monitoring "
        "real network traffic."
    )

    print(
        "Press CTRL+C to stop."
    )

    print()


    while True:

        # ----------------------------------------------------
        # Capture new live traffic
        # ----------------------------------------------------

        record = capture_window()

        if record is None:

            print(
                "No usable IP traffic detected."
            )

            continue


        # ----------------------------------------------------
        # Show traffic features
        # ----------------------------------------------------

        print_traffic_features(
            record
        )


        # ----------------------------------------------------
        # Run anomaly detection
        #
        # IMPORTANT:
        # Only the NEW live record is being detected.
        # The baseline is supplied separately.
        # ----------------------------------------------------

        result = detect_live_record(
            record,
            baseline
        )


        # ----------------------------------------------------
        # Display result
        # ----------------------------------------------------

        print_detection_result(
            result
        )


        # ----------------------------------------------------
        # Log ONLY live detections
        # ----------------------------------------------------

        log_detection(
            result
        )


except KeyboardInterrupt:

    print()
    print()
    print("===================================")
    print("      NETGUARD AI STOPPED")
    print("===================================")
    print()

    print(
        f"Detection log saved to: "
        f"{LOG_FILE}"
    )
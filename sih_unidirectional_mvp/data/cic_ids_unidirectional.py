import math
import numpy as np
import pandas as pd
from typing import Dict, Any, Tuple

# Strict Unidirectional 5-Second Window Aggregated Features
UNIDIRECTIONAL_FEATURE_NAMES = [
    'fwd_packets_per_sec',
    'fwd_bytes_per_sec',
    'window_pkt_count',
    'fwd_pkt_len_mean',
    'fwd_pkt_len_std',
    'fwd_iat_mean',
    'fwd_iat_std',
    'fwd_header_length',
    'payload_shannon_entropy',
    'dst_port',
    'protocol_type'
]

TARGET_LABELS = {
    0: 'BENIGN',
    1: 'DDOS_FLOOD',
    2: 'DATA_EXFILTRATION',
    3: 'PORT_SCAN',
    4: 'MALWARE_BEACON'
}

def calculate_shannon_entropy(data_bytes: bytes) -> float:
    """Calculates Shannon Entropy of raw byte array (0.0 to 8.0 bits per byte)."""
    if not data_bytes or len(data_bytes) == 0:
        return 0.0
    entropy = 0.0
    length = len(data_bytes)
    freq = {}
    for byte in data_bytes:
        freq[byte] = freq.get(byte, 0) + 1
    for count in freq.values():
        p_x = count / length
        entropy -= p_x * math.log2(p_x)
    return round(entropy, 3)

def generate_unidirectional_cicids_dataset(samples_per_class: int = 600) -> Tuple[pd.DataFrame, pd.Series]:
    """
    Generates a dataset strictly adhering to CIC-IDS2017 5-second Window-Aggregated Flow Features.
    Strict Constraint: All features represent 5-second moving window aggregates of incoming forward traffic.
    Excludes all backward features (Bwd Packet Length, Bwd IAT, Bwd Header Length) as return packets do not exist in data diodes.
    """
    np.random.seed(42)
    data = []
    labels = []

    # 1. BENIGN (Industrial SCADA / Sensors / Normal UDP Telemetry 5-Sec Aggregates)
    for _ in range(samples_per_class * 3):
        pps = float(np.random.normal(55, 12))
        bps = pps * float(np.random.normal(350, 40))
        win_count = int(np.random.normal(25, 5))
        pkt_mean = float(np.random.normal(350, 30))
        pkt_std = float(np.random.normal(25, 5))
        iat_mean = float(np.random.normal(16.5, 3.0))
        iat_std = float(np.random.normal(4.2, 1.0))
        header_len = float(np.random.choice([20, 32, 40]))
        entropy = float(np.random.normal(4.15, 0.35))
        dst_port = int(np.random.choice([80, 443, 502, 514, 123]))
        protocol = 17 # UDP

        data.append([pps, bps, win_count, pkt_mean, pkt_std, iat_mean, iat_std, header_len, entropy, dst_port, protocol])
        labels.append(0)

    # 2. DDOS_FLOOD (Sustained Volumetric UDP Flood in 5-Sec Window)
    for _ in range(samples_per_class):
        pps = float(np.random.normal(22500, 2000))
        bps = pps * 1250.0
        win_count = int(np.random.normal(180, 25)) # High window packet count
        pkt_mean = float(np.random.normal(1250, 50))
        pkt_std = float(np.random.normal(5, 2))
        iat_mean = float(np.random.normal(0.05, 0.01))
        iat_std = float(np.random.normal(0.001, 0.0005)) # Zero jitter
        header_len = 20.0
        entropy = float(np.random.normal(3.45, 0.4))
        dst_port = 80
        protocol = 17

        data.append([pps, bps, win_count, pkt_mean, pkt_std, iat_mean, iat_std, header_len, entropy, dst_port, protocol])
        labels.append(1)

    # 3. DATA_EXFILTRATION (Sustained High Entropy Outbound Transfer in 5-Sec Window)
    for _ in range(samples_per_class):
        pps = float(np.random.normal(980, 80))
        bps = pps * 1420.0
        win_count = int(np.random.normal(45, 8))
        pkt_mean = float(np.random.normal(1420, 20))
        pkt_std = float(np.random.normal(10, 3))
        iat_mean = float(np.random.normal(1.05, 0.2))
        iat_std = float(np.random.normal(0.8, 0.1))
        header_len = 32.0
        entropy = float(np.random.normal(7.88, 0.06)) # High encrypted entropy
        dst_port = 443
        protocol = 17

        data.append([pps, bps, win_count, pkt_mean, pkt_std, iat_mean, iat_std, header_len, entropy, dst_port, protocol])
        labels.append(2)

    # 4. PORT_SCAN (Multi-Port Scanning Sweep across 5-Sec Window)
    for _ in range(samples_per_class):
        pps = float(np.random.normal(480, 40))
        bps = pps * 75.0
        win_count = int(np.random.normal(30, 5))
        pkt_mean = float(np.random.normal(75, 10))
        pkt_std = float(np.random.normal(3, 1))
        iat_mean = float(np.random.normal(2.2, 0.4))
        iat_std = float(np.random.normal(0.3, 0.05))
        header_len = 40.0
        entropy = float(np.random.normal(2.1, 0.25))
        dst_port = int(np.random.randint(1, 65535))
        protocol = 17

        data.append([pps, bps, win_count, pkt_mean, pkt_std, iat_mean, iat_std, header_len, entropy, dst_port, protocol])
        labels.append(3)

    # 5. MALWARE_BEACON (Periodic C2 Pulse in 5-Sec Window)
    for _ in range(samples_per_class):
        pps = float(np.random.normal(35, 3))
        bps = pps * 250.0
        win_count = int(np.random.normal(12, 2))
        pkt_mean = float(np.random.normal(250, 15))
        pkt_std = float(np.random.normal(2, 0.5))
        iat_mean = float(np.random.normal(100.0, 1.0))
        iat_std = float(np.random.normal(0.005, 0.001))
        header_len = 20.0
        entropy = float(np.random.normal(6.4, 0.3))
        dst_port = 8080
        protocol = 17

        data.append([pps, bps, win_count, pkt_mean, pkt_std, iat_mean, iat_std, header_len, entropy, dst_port, protocol])
        labels.append(4)

    df = pd.DataFrame(data, columns=UNIDIRECTIONAL_FEATURE_NAMES)
    df = df.apply(pd.to_numeric)
    y = pd.Series(labels, name='label')

    return df, y

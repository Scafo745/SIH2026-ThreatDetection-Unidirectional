# PROJECT ARCHITECTURE & COMPREHENSIVE DESIGN SPECIFICATION
**SIH 2026 Problem Statement SIH26145 — National Technical Research Organisation (NTRO)**
**Title:** AI-Based Detection of Cyber-Threats in Unidirectional IP Traffic (5-Second Group Batch Engine Edition)

---

## 1. Executive Problem Context & Domain Constraints

### Hardware Data Diode & Simplex Network Architecture
In high-security critical infrastructure (defense enclaves, nuclear facilities, OT/SCADA systems), networks mirror traffic into isolated monitoring enclaves through **Hardware Data Diodes** (unidirectional gateways).

```
                      PHYSICAL UNIDIRECTIONAL DIODE GATEWAY
 [ Production / SCADA Network ]                                [ Air-Gapped Monitoring Enclave ]
+------------------------------+     OPTICAL FIBER LASER     +--------------------------------+
| Sensors / Telemetry / Hosts  |============================>|  FlowSentinel 5s Batch Engine  |
| - Forward Packets (Fwd Pps)  |   (Zero Reverse Channel /   |  - Continuous Packet Buffer    |
| - Forward Bytes (Fwd Bps)    |    Zero Return Packets /    |  - 5s Flow Group Aggregator    |
| - Forward IAT & Entropy      |    No TCP ACK Permitted)    |  - Batch AI Window Classifier  |
+------------------------------+                             +--------------------------------+
```

### Core Technical Restraint
Because data travels strictly from source to destination ($A \rightarrow B$) with **no reverse channel**, standard bi-directional netflow features (`Bwd Packet Length`, `Bwd IAT`, `Bwd Packets/s`, `Bwd Header Length`, round-trip times, TCP ACK matching) **DO NOT EXIST**.

This MVP filters features strictly to **11 Forward/Unidirectional 5-Second Window Parameters**:
1. `fwd_packets_per_sec`: Moving average rate of incoming packets per second over 5-second window.
2. `fwd_bytes_per_sec`: Moving average volume of incoming bytes per second over 5-second window.
3. `window_pkt_count`: Total packets accumulated in 5-second window.
4. `fwd_pkt_len_mean`: Average size of incoming packet frames (bytes).
5. `fwd_pkt_len_std`: Variance/Standard deviation of packet sizes.
6. `fwd_iat_mean`: Mean inter-arrival time between consecutive forward frames ($ms$).
7. `fwd_iat_std`: Standard deviation of inter-arrival time ($ms$). (Zero variance indicates automated bot/floods).
8. `fwd_header_length`: IP/UDP header length ($20, 32, 40$ bytes).
9. `payload_shannon_entropy`: Moving average Shannon Entropy ($0.0 \text{ to } 8.0$ bits/byte).
10. `dst_port`: Target destination service port ($80, 443, 502, 514, 65535$).
11. `protocol_type`: Protocol identifier ($17=\text{UDP}, 6=\text{TCP raw}, 1=\text{ICMP}$).

---

## 2. 5-Second Window Packet Accumulation & Batch Prediction Workflow

```
 [ Raw Stream ] ──(Every 350ms)──> [ 5-Second Window Buffer ]
                                              │
                                   (Every 5.0 Seconds)
                                              ▼
                                [ Flow Key Grouping Engine ]
                                (Src IP → Dst IP:Port)
                                              │
                                              ▼
                                [ Batch AI Feature Extractor ]
                                (Moving Pps, Bps, Entropy)
                                              │
                                              ▼
                                [ ML Model Classifier (.pkl) ]
                                              │
                                              ▼
                                [ Dashboard Batch Report ]
```

---

## 3. Function & File Reference for AI Agents & Developers

### A. `data/cic_ids_unidirectional.py`
- **`calculate_shannon_entropy(data_bytes: bytes) -> float`**: Calculates $H(X) = -\sum P(x) \log_2 P(x)$ on raw byte arrays.
- **`generate_unidirectional_cicids_dataset(...)`**: Generates synthetic dataset matching 5-second window forward feature distributions across 5 classes (`BENIGN`, `DDOS_FLOOD`, `DATA_EXFILTRATION`, `PORT_SCAN`, `MALWARE_BEACON`).

### B. `model/train_model.py`
- **`run_model_training(...)`**: Retrains `RandomForestClassifier` and `IsolationForest` on 5-second window features ($100.00\%$ accuracy), exporting payload to `model/unidirectional_threat_model.pkl`.

### C. `app/utils.py`
- **`predict_aggregated_flow_window(...) -> Dict[str, Any]`**: Computes 5-second moving average rates and entropy, suppressing single-packet transient noise.

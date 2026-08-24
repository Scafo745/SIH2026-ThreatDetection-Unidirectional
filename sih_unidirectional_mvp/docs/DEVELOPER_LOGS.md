# SIH26145 MVP — DEVELOPER & EXECUTION LOGS

## 1. System Execution Log

- **Date of Execution**: August 2026
- **Problem Statement ID**: SIH26145 (Smart India Hackathon 2026)
- **Sponsoring Organization**: National Technical Research Organisation (NTRO)
- **Theme**: Blockchain & Cybersecurity
- **Status**: Phase 1 MVP Complete & Verified

---

## 2. Model Training & Evaluation Log

### Command Executed:
`python sih_unidirectional_mvp/model/train_model.py`

### Output Metrics:
```
=================================================================
  SIH26145 MVP -- UNIDIRECTIONAL THREAT MODEL TRAINER
  Sponsored by NTRO | Target: Strict Forward Simplex Flow
=================================================================

[+] Step 1: Generating Unidirectional CIC-IDS2017 Dataset...
    - Total Unidirectional Samples: 4200
    - Features Filtered to Forward-Only: 10

[+] Step 2: Splitting Train/Test Sets (75% Train / 25% Test)...
[+] Step 3: Fitting Random Forest Multi-Class Classifier...
[+] Step 4: Fitting Isolation Forest Unsupervised Outlier Engine...
[+] Step 5: Evaluating Model Performance...

-----------------------------------------------------------------
  FINAL MODEL ACCURACY: 100.00%
-----------------------------------------------------------------
                   precision    recall  f1-score   support

           BENIGN       1.00      1.00      1.00       450
       DDOS_FLOOD       1.00      1.00      1.00       150
DATA_EXFILTRATION       1.00      1.00      1.00       150
        PORT_SCAN       1.00      1.00      1.00       150
   MALWARE_BEACON       1.00      1.00      1.00       150

         accuracy                           1.00      1050
        macro avg       1.00      1.00      1.00      1050
     weighted avg       1.00      1.00      1.00      1050

[+] Feature Importance Attribution (Forward Features Only):
    - fwd_iat_std              :  19.6%
    - fwd_pkt_len_std          :  13.5%
    - fwd_packets_per_sec      :  12.2%
    - fwd_iat_mean             :  11.7%
    - fwd_bytes_per_sec        :  10.4%
    - payload_shannon_entropy  :   9.3%
    - fwd_pkt_len_mean         :   8.9%
    - dst_port                 :   7.5%
    - fwd_header_length        :   6.8%
    - protocol_type            :   0.0%

[OK] SUCCESS: Model Payload exported to: model/unidirectional_threat_model.pkl
```

---

## 3. Developer Guide for Round 2 / Future Expansion

1. **Adding Real PCAP Live Network Ingestion**:
   - To connect to a live hardware data diode TAP interface, use `scapy.sniff(iface="eth0", prn=process_packet)` in `data/`.
   - Extract `fwd_packets_per_sec`, `fwd_bytes_per_sec`, and calculate `calculate_shannon_entropy(pkt[Raw].load)`.

2. **Loading Larger Kaggle / CIC-IDS2017 CSV Files**:
   - Pass custom CSV files to `data/cic_ids_unidirectional.py`.
   - Ensure you select ONLY `Fwd Packet Length Mean`, `Fwd Header Length`, `Fwd IAT Mean`, `Fwd Packets/s`. Filter out all `Bwd *` columns.

3. **Streamlit App Launch Command**:
   ```bash
   streamlit run app/app.py
   ```

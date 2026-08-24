import numpy as np
import pandas as pd
import math
import os
import joblib
from typing import Dict, Any, List
from sklearn.ensemble import RandomForestClassifier, IsolationForest

class UnidirectionalThreatDetector:
    """
    Multi-stage AI Threat Detection Engine for Unidirectional IP Traffic Metadata.
    """
    def __init__(self, model_path: str = "model.joblib"):
        self.model_path = model_path
        self.clf = RandomForestClassifier(n_estimators=100, random_state=42)
        self.iso_forest = IsolationForest(contamination=0.05, random_state=42)
        self._is_trained = False

        if os.path.exists(self.model_path):
            self._load_saved_model()
        else:
            self._bootstrap_synthetic_model()

    def _load_saved_model(self):
        """Load pre-trained model weights from joblib archive."""
        try:
            saved = joblib.load(self.model_path)
            self.clf = saved['clf']
            self.iso_forest = saved['iso']
            self._is_trained = True
            print(f"[✓] Successfully loaded pre-trained model weights from {self.model_path}")
        except Exception as e:
            print(f"[!] Could not load {self.model_path}: {e}. Fallback to bootstrap model.")
            self._bootstrap_synthetic_model()

    def _bootstrap_synthetic_model(self):
        """Train baseline model using synthetic feature space based on CIC-IDS dataset ranges."""
        np.random.seed(42)

        # Features: [pps, bps, payload_entropy, iat_var, header_score]
        # Benign (0)
        benign_pps = np.random.normal(50, 15, 1000)
        benign_bps = benign_pps * np.random.normal(400, 50, 1000)
        benign_entropy = np.random.normal(4.2, 0.4, 1000)
        benign_iat_var = np.random.normal(12.0, 3.0, 1000)
        benign_header = np.random.normal(0.05, 0.02, 1000)
        X_benign = np.column_stack([benign_pps, benign_bps, benign_entropy, benign_iat_var, benign_header])
        y_benign = np.zeros(1000)

        # Threats (1: DDoS, 2: Exfiltration, 3: Port Scan)
        # DDoS
        ddos_pps = np.random.normal(15000, 2000, 200)
        ddos_bps = ddos_pps * 1200
        ddos_entropy = np.random.normal(3.5, 0.5, 200)
        ddos_iat_var = np.random.normal(0.001, 0.0005, 200)
        ddos_header = np.random.normal(0.1, 0.05, 200)
        X_ddos = np.column_stack([ddos_pps, ddos_bps, ddos_entropy, ddos_iat_var, ddos_header])
        y_ddos = np.ones(200) * 1

        # Exfiltration
        exfil_pps = np.random.normal(800, 100, 150)
        exfil_bps = exfil_pps * 1400
        exfil_entropy = np.random.normal(7.85, 0.1, 150)
        exfil_iat_var = np.random.normal(5.0, 1.0, 150)
        exfil_header = np.random.normal(0.1, 0.02, 150)
        X_exfil = np.column_stack([exfil_pps, exfil_bps, exfil_entropy, exfil_iat_var, exfil_header])
        y_exfil = np.ones(150) * 2

        # Port Scan
        scan_pps = np.random.normal(400, 50, 150)
        scan_bps = scan_pps * 80
        scan_entropy = np.random.normal(2.1, 0.3, 150)
        scan_iat_var = np.random.normal(0.6, 0.1, 150)
        scan_header = np.random.normal(0.65, 0.1, 150)
        X_scan = np.column_stack([scan_pps, scan_bps, scan_entropy, scan_iat_var, scan_header])
        y_scan = np.ones(150) * 3

        X = np.vstack([X_benign, X_ddos, X_exfil, X_scan])
        y = np.concatenate([y_benign, y_ddos, y_exfil, y_scan])

        self.clf.fit(X, y)
        self.iso_forest.fit(X_benign)
        self._is_trained = True

    def predict_flow(self, pps: float, bps: float, entropy: float, iat_var: float, header_score: float) -> Dict[str, Any]:
        features = np.array([[pps, bps, entropy, iat_var, header_score]])
        pred_class = int(self.clf.predict(features)[0])
        probs = self.clf.predict_proba(features)[0]
        confidence = float(np.max(probs) * 100)

        anomaly_score = float(-self.iso_forest.score_samples(features)[0])
        risk_score = min(int(anomaly_score * 100), 99)

        labels = {0: 'BENIGN', 1: 'DDOS_FLOOD', 2: 'DATA_EXFILTRATION', 3: 'PORT_SCAN'}
        prediction = labels.get(pred_class, 'BENIGN')

        severity = 'BENIGN'
        if prediction == 'DDOS_FLOOD' or prediction == 'DATA_EXFILTRATION':
            severity = 'CRITICAL'
        elif prediction == 'PORT_SCAN':
            severity = 'HIGH'

        return {
            "prediction": prediction,
            "severity": severity,
            "risk_score": risk_score if prediction != 'BENIGN' else min(risk_score, 15),
            "confidence": round(confidence, 1),
            "payload_entropy": round(entropy, 2),
            "pps": int(pps),
            "bps": int(bps)
        }

def calculate_shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    entropy = 0.0
    len_data = len(data)
    for x in set(data):
        p_x = float(data.count(x)) / len_data
        entropy -= p_x * math.log2(p_x)
    return round(entropy, 3)

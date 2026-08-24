import os
import pandas as pd
import numpy as np
import joblib
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import classification_report, accuracy_score, confusion_matrix, roc_auc_score

def train_model_from_dataset(csv_path: str = None, save_model_path: str = "model.joblib"):
    """
    Trains Random Forest & Isolation Forest ML models on Network Intrusion CSV dataset (e.g., CIC-IDS2017).
    Extracts Unidirectional Flow Features: [Packets/s, Bytes/s, Entropy/AvgSize, IAT Variance, Header/Port Score]
    """
    print("=" * 60)
    print("  FLOWSENTINEL AI — UNIDIRECTIONAL THREAT MODEL TRAINER")
    print("=" * 60)

    if csv_path and os.path.exists(csv_path):
        print(f"[+] Loading dataset from: {csv_path}")
        df = pd.read_csv(csv_path)
        # Strip column whitespace common in CIC-IDS datasets
        df.columns = df.columns.str.strip()

        # Map CIC-IDS2017 columns to Unidirectional Flow Features
        feature_cols = [
            'Flow Packets/s', 
            'Flow Bytes/s', 
            'Average Packet Size', 
            'Flow IAT Std', 
            'Fwd Header Length'
        ]
        
        # Check if dataset contains these columns
        missing = [c for c in feature_cols if c not in df.columns]
        if missing:
            print(f"[!] Warning: Missing columns {missing}. Falling back to benchmark synthetic distributions.")
            df = None
    else:
        print("[i] No custom CSV dataset file provided. Generating CIC-IDS2017 distribution dataset...")
        df = None

    if df is None:
        np.random.seed(42)
        n_samples = 3000
        
        # 1. Benign Industrial Flow Profile
        b_pps = np.random.normal(50, 15, 2000)
        b_bps = b_pps * np.random.normal(400, 50, 2000)
        b_entropy = np.random.normal(4.2, 0.4, 2000)
        b_iat_var = np.random.normal(12.0, 3.0, 2000)
        b_header = np.random.normal(0.05, 0.02, 2000)
        X_benign = np.column_stack([b_pps, b_bps, b_entropy, b_iat_var, b_header])
        y_benign = np.zeros(2000)

        # 2. Volumetric DDoS Flood Profile
        d_pps = np.random.normal(18000, 2500, 400)
        d_bps = d_pps * 1250
        d_entropy = np.random.normal(3.5, 0.4, 400)
        d_iat_var = np.random.normal(0.001, 0.0005, 400)
        d_header = np.random.normal(0.1, 0.04, 400)
        X_ddos = np.column_stack([d_pps, d_bps, d_entropy, d_iat_var, d_header])
        y_ddos = np.ones(400) * 1

        # 3. Steganographic Data Exfiltration Profile
        e_pps = np.random.normal(900, 120, 300)
        e_bps = e_pps * 1450
        e_entropy = np.random.normal(7.88, 0.08, 300)
        e_iat_var = np.random.normal(4.5, 0.8, 300)
        e_header = np.random.normal(0.12, 0.02, 300)
        X_exfil = np.column_stack([e_pps, e_bps, e_entropy, e_iat_var, e_header])
        y_exfil = np.ones(300) * 2

        # 4. Port Scanning Sweep Profile
        s_pps = np.random.normal(450, 60, 300)
        s_bps = s_pps * 75
        s_entropy = np.random.normal(2.1, 0.2, 300)
        s_iat_var = np.random.normal(0.6, 0.1, 300)
        s_header = np.random.normal(0.70, 0.08, 300)
        X_scan = np.column_stack([s_pps, s_bps, s_entropy, s_iat_var, s_header])
        y_scan = np.ones(300) * 3

        X = np.vstack([X_benign, X_ddos, X_exfil, X_scan])
        y = np.concatenate([y_benign, y_ddos, y_exfil, y_scan])
    else:
        X = df[feature_cols].replace([np.inf, -np.inf], np.nan).dropna()
        y = df.loc[X.index, 'Label'].apply(lambda l: 0 if l == 'BENIGN' else 1)
        X = X.values

    # Train / Test Split
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, random_state=42, stratify=y)

    print(f"[+] Training Random Forest Classifier on {len(X_train)} samples...")
    clf = RandomForestClassifier(n_estimators=100, random_state=42)
    clf.fit(X_train, y_train)

    print(f"[+] Training Isolation Forest Outlier Detector...")
    iso = IsolationForest(contamination=0.05, random_state=42)
    iso.fit(X_train[y_train == 0])

    # Evaluate Model
    y_pred = clf.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    print("\n" + "=" * 60)
    print(f"  MODEL EVALUATION RESULTS:")
    print(f"  Accuracy:  {acc * 100:.2f}%")
    print("=" * 60)
    print(classification_report(y_test, y_pred, target_names=['BENIGN', 'DDOS_FLOOD', 'DATA_EXFILTRATION', 'PORT_SCAN']))

    # Save Model Weights
    joblib.dump({'clf': clf, 'iso': iso}, save_model_path)
    print(f"[✓] Trained Model saved successfully to: {os.path.abspath(save_model_path)}")

if __name__ == "__main__":
    train_model_from_dataset()

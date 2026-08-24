import os
import sys
import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import classification_report, accuracy_score, confusion_matrix

# Add parent directory to python path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from data.cic_ids_unidirectional import (
    generate_unidirectional_cicids_dataset,
    UNIDIRECTIONAL_FEATURE_NAMES,
    TARGET_LABELS
)

def run_model_training(export_path: str = None) -> str:
    if export_path is None:
        export_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'unidirectional_threat_model.pkl')

    print("=" * 65)
    print("  SIH26145 MVP -- UNIDIRECTIONAL THREAT MODEL TRAINER")
    print("  Sponsored by NTRO | Target: Strict Forward Simplex Flow")
    print("=" * 65)

    print("\n[+] Step 1: Generating Unidirectional CIC-IDS2017 Dataset...")
    X, y = generate_unidirectional_cicids_dataset(samples_per_class=600)
    print(f"    - Total Unidirectional Samples: {len(X)}")
    print(f"    - Features Filtered to Forward-Only: {len(UNIDIRECTIONAL_FEATURE_NAMES)}")

    print("\n[+] Step 2: Splitting Train/Test Sets (75% Train / 25% Test)...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )

    print("\n[+] Step 3: Fitting Random Forest Multi-Class Classifier...")
    clf = RandomForestClassifier(
        n_estimators=100,
        max_depth=12,
        random_state=42,
        n_jobs=-1
    )
    clf.fit(X_train, y_train)

    print("\n[+] Step 4: Fitting Isolation Forest Unsupervised Outlier Engine...")
    iso = IsolationForest(contamination=0.05, random_state=42)
    iso.fit(X_train[y_train == 0])

    print("\n[+] Step 5: Evaluating Model Performance...")
    y_pred = clf.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    conf_mat = confusion_matrix(y_test, y_pred)

    print("\n" + "-" * 65)
    print(f"  FINAL MODEL ACCURACY: {accuracy * 100:.2f}%")
    print("-" * 65)
    print(classification_report(y_test, y_pred, target_names=[TARGET_LABELS[i] for i in range(5)]))

    # Feature Importance Attribution
    importances = clf.feature_importances_
    feat_imp = sorted(zip(UNIDIRECTIONAL_FEATURE_NAMES, importances), key=lambda x: x[1], reverse=True)

    print("\n[+] Feature Importance Attribution (Forward Features Only):")
    for feat, imp in feat_imp:
        print(f"    - {feat:<25}: {imp * 100:>5.1f}%")

    # Package Model Artifact
    model_payload = {
        'classifier': clf,
        'isolation_forest': iso,
        'feature_names': UNIDIRECTIONAL_FEATURE_NAMES,
        'target_labels': TARGET_LABELS,
        'accuracy': accuracy,
        'confusion_matrix': conf_mat,
        'feature_importances': dict(feat_imp)
    }

    joblib.dump(model_payload, export_path)
    print(f"\n[OK] SUCCESS: Model Payload exported to: {os.path.abspath(export_path)}")
    print("=" * 65)
    return export_path

if __name__ == '__main__':
    run_model_training()

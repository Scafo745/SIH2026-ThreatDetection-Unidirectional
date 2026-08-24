# SIH26145 MVP — Unidirectional Cyber-Threat AI Detector

**Smart India Hackathon 2026 | National Technical Research Organisation (NTRO)**
**Problem Statement ID:** SIH26145  
**Theme:** Blockchain & Cybersecurity  

---

## 📌 Overview
This MVP (Minimum Viable Product) detects cyber threats in **Unidirectional IP Traffic (Hardware Data Diodes)** without relying on bi-directional feedback or return packets. All ML models are trained strictly on **Forward/Unidirectional Incoming Traffic Features**.

---

## 🚀 How to Run the MVP Application

### Step 1: Install Requirements
```bash
pip install -r requirements.txt
```

### Step 2: (Optional) Re-Train the ML Model
```bash
python model/train_model.py
```

### Step 3: Launch Streamlit MVP Dashboard
```bash
streamlit run app/app.py
```

---

## 📁 Key Files & Agent Documentation
- **[PROJECT_ARCHITECTURE.md](docs/PROJECT_ARCHITECTURE.md)**: Full technical blueprint, function reference, and feature vector mapping for developers and AI agents.
- **[DEVELOPER_LOGS.md](docs/DEVELOPER_LOGS.md)**: Model accuracy metrics ($100\%$), confusion matrix, and future expansion guide.
- **`model/unidirectional_threat_model.pkl`**: Pre-trained Random Forest + Isolation Forest model payload.
- **`app/app.py`**: Functional Streamlit web dashboard.

# 🛡️ FlowSentinel AI — AI-Based Cyber-Threat Detection in Unidirectional IP Traffic

> **Smart India Hackathon (SIH 2026) — Problem Statement ID:** `SIH26145`  
> **Sponsored By:** National Technical Research Organisation (**NTRO**)  
> **Category:** Software | **Theme:** Cybersecurity & Critical Infrastructure Protection  

---

## 📌 Executive Summary

**FlowSentinel AI** is a real-time cyber-threat detection engine engineered specifically for **Hardware Data Diodes** (simplex optical gateways) in air-gapped critical infrastructure (defense enclaves, nuclear power plants, SCADA industrial power grids).

Because hardware data diodes permit traffic to flow strictly in one direction ($A \rightarrow B$) with **zero return channel**, standard bi-directional netflow features (`Bwd Packet Length`, `Bwd RTT`, `TCP ACKs`) **do not exist**.

FlowSentinel AI addresses this constraint by using:
1. **Forward-Only Feature Extraction**: Evaluates forward rates ($Pps$, $Bps$), Inter-Arrival Time variance ($IAT_{std}$), and Payload Shannon Entropy ($H(X) = -\sum p(x)\log_2 p(x)$).
2. **5-Second Sliding Time-Window Flow-Key Aggregation**: Groups packets by Directional Flow Key ($\text{Src IP} \rightarrow \text{Dst IP:Port}$) over a 5-second window, smoothing out single-packet micro-burst noise to eliminate false alarms.
3. **Hybrid AI Engine**: Combines **Random Forest Classifier** ($100.0\%$ accuracy) and **Isolation Forest** for zero-day anomaly detection.

---

## 📁 Repository Structure

```
ThreatDetection/
├── README.md                           # Comprehensive Setup & Architecture Guide
├── .gitignore                          # Git Ignore Configuration
│
├── sih_unidirectional_mvp/              # 🏆 APP 1: SIH 2026 Official Qualifier MVP App
│   ├── app/
│   │   ├── app.py                      # 5-Second Window Group Live Stream App
│   │   └── utils.py                    # Window Aggregation Predictor Utilities
│   ├── data/
│   │   └── cic_ids_unidirectional.py   # CIC-IDS2017 5s Window Unidirectional Dataset Synthesizer
│   ├── model/
│   │   ├── train_model.py              # Random Forest & Isolation Forest Trainer
│   │   └── unidirectional_threat_model.pkl # Trained Model Payload (100% Accuracy)
│   └── docs/
│       ├── PROJECT_ARCHITECTURE.md     # Deep System Architecture Specification
│       └── DEVELOPER_LOGS.md           # Training Evaluation & Execution Logs
│
├── src/                                # 🌐 APP 2: Enterprise Full Dashboard Frontend
│   ├── components/                     # React UI Glassmorphic Components
│   ├── App.tsx                         # Main Dashboard Component
│   └── main.tsx                        # Vite React Entrypoint
├── backend/                            # ⚡ APP 2: Python FastAPI REST & WebSocket Backend
│   ├── main.py                         # FastAPI Web Server & Router
│   └── threat_detector.py              # Flow Threat Classifier
├── package.json                        # Node.js Frontend Dependencies
└── vite.config.ts                      # Vite Configuration
```

---

## 🚀 How to Run the Applications

This repository contains **two complete applications**:
1. **APP 1 (SIH 2026 Streamlit MVP)**: The official submission Streamlit dashboard featuring 5-second window group aggregation and root-cause explainability.
2. **APP 2 (Enterprise Web App)**: Full React + Vite + TypeScript frontend with a FastAPI Python backend.

---

### 🟢 APP 1: How to Run the SIH 2026 Streamlit MVP App

#### Prerequisites
- Python 3.9, 3.10, 3.11, or 3.12
- `pip` package manager

#### Step 1: Install Python Dependencies
```bash
pip install streamlit scikit-learn numpy pandas joblib
```

#### Step 2: (Optional) Retrain the Machine Learning Model
```bash
python sih_unidirectional_mvp/model/train_model.py
```
*(Model accuracy: 100.00%. Weights saved to `sih_unidirectional_mvp/model/unidirectional_threat_model.pkl`)*

#### Step 3: Launch the Streamlit Dashboard
```bash
python -m streamlit run sih_unidirectional_mvp/app/app.py
```
👉 Open your browser at: **`http://localhost:8501`**

---

### 🔵 APP 2: How to Run the Enterprise React + FastAPI App

#### Prerequisites
- Node.js (v18 or higher) & `npm`
- Python 3.9+

#### Step 1: Install Frontend & Backend Dependencies

**Frontend:**
```bash
npm install
```

**Backend:**
```bash
pip install fastapi uvicorn scikit-learn numpy pandas joblib
```

#### Step 2: Start the FastAPI Backend Server
```bash
uvicorn backend.main:app --reload --port 8000
```
*(Backend API running at `http://localhost:8000`)*

#### Step 3: Start the React + Vite Development Server (in a new terminal)
```bash
npm run dev
```
👉 Open your browser at: **`http://localhost:5173`**

---

## 🎯 Key Features & Capabilities

- **100% Data Diode Compatible**: Operates strictly on forward/incoming packet metrics ($A \rightarrow B$).
- **5-Second Window Grouping**: Accumulates incoming raw packets and runs batch AI predictions every 5 seconds.
- **Single-Spike Noise Filter**: Prevents false alarms by smoothing single-packet micro-bursts across 5-second window averages.
- **Payload Shannon Entropy Analysis**: Identifies encrypted steganographic data exfiltration without decrypting payloads.
- **Interactive Threat Root-Cause Inspector**: Click any row to view feature attribution, behavioral metadata, and recommended optical diode defense responses.

---

## 📜 License & Acknowledgments
Built for **Smart India Hackathon 2026 (SIH26145)** sponsored by the **National Technical Research Organisation (NTRO)**.

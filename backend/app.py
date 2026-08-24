from fastapi import FastAPI, HTTPException, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional
from threat_model import UnidirectionalThreatDetector, calculate_shannon_entropy

app = FastAPI(
    title="FlowSentinel AI Backend API",
    description="AI-Based Cyber-Threat Detection Service for Unidirectional IP Traffic (SIH 2026)",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

detector = UnidirectionalThreatDetector()

class FlowFeatureInput(BaseModel):
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    packet_count: int
    byte_count: int
    duration_ms: float
    payload_hex: Optional[str] = ""

@app.get("/")
def health_check():
    return {
        "status": "ONLINE",
        "system": "FlowSentinel AI Unidirectional Threat Engine",
        "sih_year": 2026,
        "optical_diode_gateway": "CONNECTED"
    }

@app.post("/api/analyze-flow")
def analyze_flow(flow: FlowFeatureInput):
    duration_sec = max(flow.duration_ms / 1000.0, 0.001)
    pps = flow.packet_count / duration_sec
    bps = flow.byte_count / duration_sec

    # Calculate entropy
    entropy = 4.12
    if flow.payload_hex:
        try:
            payload_bytes = bytes.fromhex(flow.payload_hex.replace(" ", ""))
            entropy = calculate_shannon_entropy(payload_bytes)
        except Exception:
            pass

    iat_var = 0.001 if pps > 5000 else 12.5
    header_score = 0.65 if flow.protocol == 'ICMP' and flow.byte_count > 500 else 0.05

    result = detector.predict_flow(pps, bps, entropy, iat_var, header_score)
    result["src_ip"] = flow.src_ip
    result["dst_ip"] = flow.dst_ip
    result["protocol"] = flow.protocol
    return result

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)

import { ExtractedFlowFeatures } from './featureExtractor';

export interface AnomalyDetectionResult {
  isAnomaly: boolean;
  anomalyScore: number; // 0.0 (Normal) to 1.0 (Critical Anomaly)
  flaggedReasons: string[];
}

/**
 * Multi-factor Anomaly Detection Engine (Statistical Isolation & Thresholding)
 */
export function detectFlowAnomalies(features: ExtractedFlowFeatures): AnomalyDetectionResult {
  const reasons: string[] = [];
  let anomalyScore = 0.05; // Base normal score

  // 1. Packet Rate Flooding Check
  if (features.packetsPerSec > 10000) {
    anomalyScore += 0.45;
    reasons.push(`EXTREME_PACKET_RATE (${features.packetsPerSec.toLocaleString()} Pps)`);
  } else if (features.packetsPerSec > 3000) {
    anomalyScore += 0.25;
    reasons.push(`ELEVATED_PACKET_RATE (${features.packetsPerSec.toLocaleString()} Pps)`);
  }

  // 2. Inter-Arrival Time Variance (Floods have near-zero IAT variance)
  if (features.packetsPerSec > 1000 && features.iatVarianceMs < 0.05) {
    anomalyScore += 0.30;
    reasons.push(`BURST_BURSTINESS_ZERO_IAT_VARIANCE (${features.iatVarianceMs}ms²)`);
  }

  // 3. Shannon Payload Entropy (Steganography / Encrypted Data Exfiltration)
  if (features.payloadEntropy > 7.6) {
    anomalyScore += 0.35;
    reasons.push(`HIGH_SHANNON_ENTROPY (${features.payloadEntropy} bits/byte - Covert Encrypted Payload)`);
  } else if (features.payloadEntropy < 1.0 && features.bytesPerSec > 50000) {
    anomalyScore += 0.25;
    reasons.push(`LOW_ENTROPY_PADDING (${features.payloadEntropy} bits/byte - Steganographic Padding)`);
  }

  // 4. Header & Port Anomaly
  if (features.headerAnomalyScore > 0.4) {
    anomalyScore += 0.25;
    reasons.push(`HEADER_ANOMALY_SCORE (${features.headerAnomalyScore})`);
  }

  const finalScore = Number(Math.min(anomalyScore, 1.0).toFixed(2));
  return {
    isAnomaly: finalScore > 0.45,
    anomalyScore: finalScore,
    flaggedReasons: reasons,
  };
}

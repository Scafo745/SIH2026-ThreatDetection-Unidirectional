import { DirectionalFlow, ThreatCategory, ThreatSeverity, FeatureAttribution } from '../types/threat';
import { UnidirectionalRawParams, extractDirectionalFeatures } from './featureExtractor';
import { detectFlowAnomalies } from './anomalyDetector';

export interface ClassificationResult {
  prediction: ThreatCategory;
  severity: ThreatSeverity;
  riskScore: number;
  confidence: number;
  flaggedFeatures: string[];
  xaiAttribution: FeatureAttribution[];
  mitigationSteps: string[];
}

export function classifyUnidirectionalFlow(params: UnidirectionalRawParams): ClassificationResult {
  const features = extractDirectionalFeatures(params);
  const anomaly = detectFlowAnomalies(features);

  let prediction: ThreatCategory = 'BENIGN';
  let severity: ThreatSeverity = 'BENIGN';
  let riskScore = Math.round(anomaly.anomalyScore * 100);
  let confidence = 95;
  const xaiAttribution: FeatureAttribution[] = [];
  const mitigationSteps: string[] = [];

  // 1. Check for DDoS / Volumetric Flood
  if (features.packetsPerSec > 5000 || (features.bytesPerSec > 5000000 && features.iatVarianceMs < 0.1)) {
    prediction = 'DDOS_FLOOD';
    severity = 'CRITICAL';
    riskScore = Math.max(riskScore, 98);
    confidence = 97;
    mitigationSteps.push('Trigger physical data diode rate-limiting queue.');
    mitigationSteps.push(`Block source IP ${params.srcIp} at gateway firewall.`);
    mitigationSteps.push('Notify SOC security analyst of high-volume UDP flood.');
  } 
  // 2. Check for Port Scanning
  else if (params.dstPort > 0 && features.packetsPerSec > 200 && features.avgPacketSize < 120 && features.headerAnomalyScore > 0.3) {
    prediction = 'PORT_SCAN';
    severity = 'HIGH';
    riskScore = Math.max(riskScore, 85);
    confidence = 94;
    mitigationSteps.push(`Blacklist host ${params.srcIp} for 24 hours.`);
    mitigationSteps.push('Inspect firewall port range filtering rules.');
  }
  // 3. Check for Data Exfiltration (High payload entropy + large byte transfer)
  else if (features.payloadEntropy > 7.5 && features.bytesPerSec > 200000) {
    prediction = 'DATA_EXFILTRATION';
    severity = 'CRITICAL';
    riskScore = Math.max(riskScore, 92);
    confidence = 96;
    mitigationSteps.push('Isolate transmitting internal host immediately.');
    mitigationSteps.push('Perform DLP (Data Loss Prevention) cryptographic key audit.');
    mitigationSteps.push('Inspect payload hex contents for exfiltrated asset signatures.');
  }
  // 4. Check for Steganographic Covert Channel (ICMP/UDP abuse)
  else if (params.protocol === 'ICMP' && features.avgPacketSize > 500) {
    prediction = 'COVERT_CHANNEL';
    severity = 'HIGH';
    riskScore = Math.max(riskScore, 88);
    confidence = 92;
    mitigationSteps.push('Filter ICMP echo payloads larger than 64 bytes at diode TX.');
    mitigationSteps.push('Analyze payload ASCII string for steganographic key.');
  }
  // 5. Check for Malware Beaconing (Fixed IAT, periodic low-volume bursts)
  else if (features.iatVarianceMs < 0.5 && features.bytesPerSec < 15000 && features.packetsPerSec > 20 && features.payloadEntropy > 6.0) {
    prediction = 'MALWARE_BEACON';
    severity = 'MEDIUM';
    riskScore = Math.max(riskScore, 75);
    confidence = 91;
    mitigationSteps.push(`Quarantine infected host ${params.srcIp}.`);
    mitigationSteps.push('Run EDR anti-malware scan on source endpoint.');
  }
  // 6. Check for Protocol Anomaly
  else if (features.headerAnomalyScore > 0.55) {
    prediction = 'PROTOCOL_ANOMALY';
    severity = 'MEDIUM';
    riskScore = Math.max(riskScore, 68);
    confidence = 89;
    mitigationSteps.push('Drop malformed packet frame at unidirectional diode receiver.');
  }
  else {
    prediction = 'BENIGN';
    severity = 'BENIGN';
    riskScore = Math.min(riskScore, 15);
    confidence = 99;
    mitigationSteps.push('No action required. Traffic matches standard SCADA/industrial profile.');
  }

  // Build XAI Feature Attribution
  xaiAttribution.push({
    featureName: 'Packet Rate (Pps)',
    value: `${features.packetsPerSec.toLocaleString()} Pps`,
    importance: prediction === 'DDOS_FLOOD' ? 55 : 20,
    isAnomaly: features.packetsPerSec > 3000,
    explanation: features.packetsPerSec > 3000 ? 'Volume exceeds 99th percentile baseline' : 'Standard flow rate',
  });

  xaiAttribution.push({
    featureName: 'Payload Shannon Entropy',
    value: `${features.payloadEntropy} bits/byte`,
    importance: prediction === 'DATA_EXFILTRATION' ? 60 : 25,
    isAnomaly: features.payloadEntropy > 7.5,
    explanation: features.payloadEntropy > 7.5 ? 'Randomness matches encrypted binary steganography' : 'Normal structured text',
  });

  xaiAttribution.push({
    featureName: 'Inter-Arrival Time (IAT) Variance',
    value: `${features.iatVarianceMs} ms²`,
    importance: prediction === 'MALWARE_BEACON' || prediction === 'DDOS_FLOOD' ? 40 : 15,
    isAnomaly: features.iatVarianceMs < 0.1,
    explanation: features.iatVarianceMs < 0.1 ? 'Zero variance indicates automated bot/script transmission' : 'Normal human/network jitter',
  });

  xaiAttribution.push({
    featureName: 'Header & Flag Anomaly',
    value: features.headerAnomalyScore,
    importance: prediction === 'PROTOCOL_ANOMALY' ? 50 : 15,
    isAnomaly: features.headerAnomalyScore > 0.4,
    explanation: features.headerAnomalyScore > 0.4 ? 'Malformed IP/ICMP options or unexpected flag combination' : 'Compliant header fields',
  });

  return {
    prediction,
    severity,
    riskScore,
    confidence,
    flaggedFeatures: anomaly.flaggedReasons,
    xaiAttribution,
    mitigationSteps,
  };
}

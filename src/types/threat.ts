export type Protocol = 'UDP' | 'TCP' | 'ICMP' | 'RAW_IP' | 'DNS' | 'MODBUS';
export type ThreatSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'BENIGN';
export type ThreatCategory = 
  | 'BENIGN'
  | 'DDOS_FLOOD'
  | 'PORT_SCAN'
  | 'DATA_EXFILTRATION'
  | 'MALWARE_BEACON'
  | 'PROTOCOL_ANOMALY'
  | 'COVERT_CHANNEL';

export interface DirectionalFlow {
  id: string;
  timestamp: number;
  timeString: string;
  srcIp: string;
  dstIp: string;
  srcPort: number;
  dstPort: number;
  protocol: Protocol;
  packetCount: number;
  byteCount: number;
  durationMs: number;
  packetsPerSec: number;
  bytesPerSec: number;
  avgPacketSize: number;
  payloadEntropy: number; // 0.0 to 8.0 bits/byte
  iatMeanMs: number;
  iatVarianceMs: number;
  headerAnomalyScore: number; // 0.0 to 1.0
  riskScore: number; // 0 to 100
  prediction: ThreatCategory;
  severity: ThreatSeverity;
  confidence: number; // 0 to 100 %
  rawPayloadHex?: string;
  rawPayloadAscii?: string;
  flaggedFeatures: string[];
}

export interface FeatureAttribution {
  featureName: string;
  value: string | number;
  importance: number; // percentage (e.g. 45%)
  isAnomaly: boolean;
  explanation: string;
}

export interface ThreatAlert {
  id: string;
  timestamp: number;
  flowId: string;
  threatType: ThreatCategory;
  severity: ThreatSeverity;
  srcIp: string;
  dstIp: string;
  protocol: Protocol;
  riskScore: number;
  confidence: number;
  summary: string;
  mitigationSteps: string[];
  xaiAttribution: FeatureAttribution[];
}

export interface DataDiodeStatus {
  txStatus: 'ONLINE' | 'DEGRADED' | 'OFFLINE';
  rxStatus: 'ONLINE' | 'DEGRADED' | 'OFFLINE';
  opticalLinkIntegrity: number; // 0 to 100 %
  bufferUsagePercent: number; // 0 to 100 %
  packetsTransmittedTotal: number;
  threatsBlockedTotal: number;
  currentThroughputMbps: number;
}

export interface ModelMetrics {
  accuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
  rocAuc: number;
  confusionMatrix: {
    trueBenign: number;
    falseBenign: number;
    trueThreat: number;
    falseThreat: number;
  };
  inferenceLatencyMs: number;
}

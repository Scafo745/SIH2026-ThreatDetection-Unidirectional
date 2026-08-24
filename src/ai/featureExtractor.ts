import { calculateShannonEntropy } from './payloadEntropy';
import { Protocol } from '../types/threat';

export interface UnidirectionalRawParams {
  srcIp: string;
  dstIp: string;
  srcPort: number;
  dstPort: number;
  protocol: Protocol;
  packetCount: number;
  byteCount: number;
  durationMs: number;
  iatListMs?: number[];
  payloadSample?: string;
  headerFlags?: number;
}

export interface ExtractedFlowFeatures {
  packetsPerSec: number;
  bytesPerSec: number;
  avgPacketSize: number;
  payloadEntropy: number;
  iatMeanMs: number;
  iatVarianceMs: number;
  headerAnomalyScore: number;
  isHighPortNumber: boolean;
  isUncommonProtocol: boolean;
}

export function extractDirectionalFeatures(params: UnidirectionalRawParams): ExtractedFlowFeatures {
  const durationSec = Math.max(params.durationMs / 1000, 0.001);
  const packetsPerSec = Math.round(params.packetCount / durationSec);
  const bytesPerSec = Math.round(params.byteCount / durationSec);
  const avgPacketSize = Math.round(params.byteCount / Math.max(params.packetCount, 1));

  // Inter-arrival time calculations
  let iatMeanMs = 10;
  let iatVarianceMs = 5;

  if (params.iatListMs && params.iatListMs.length > 0) {
    const sum = params.iatListMs.reduce((a, b) => a + b, 0);
    iatMeanMs = sum / params.iatListMs.length;
    const sqDiffs = params.iatListMs.map(val => Math.pow(val - iatMeanMs, 2));
    iatVarianceMs = sqDiffs.reduce((a, b) => a + b, 0) / params.iatListMs.length;
  } else {
    // Estimate IAT from total duration and packet count
    iatMeanMs = params.durationMs / Math.max(params.packetCount, 1);
    // Flooding attacks have near-zero variance
    iatVarianceMs = packetsPerSec > 5000 ? 0.001 : 12.5;
  }

  // Shannon Entropy
  const payloadEntropy = params.payloadSample 
    ? calculateShannonEntropy(params.payloadSample)
    : (params.protocol === 'UDP' && bytesPerSec > 1000000 ? 7.85 : 4.12);

  // Header anomaly score
  let headerAnomalyScore = 0.05;
  if (params.protocol === 'ICMP' && params.byteCount > 1000) {
    headerAnomalyScore += 0.65; // Large ICMP echo payload
  }
  if (params.dstPort > 49152 && params.srcPort > 49152) {
    headerAnomalyScore += 0.25;
  }
  if (params.headerFlags && params.headerFlags > 32) {
    headerAnomalyScore += 0.40;
  }

  return {
    packetsPerSec,
    bytesPerSec,
    avgPacketSize,
    payloadEntropy,
    iatMeanMs: Number(iatMeanMs.toFixed(2)),
    iatVarianceMs: Number(iatVarianceMs.toFixed(4)),
    headerAnomalyScore: Number(Math.min(headerAnomalyScore, 1.0).toFixed(2)),
    isHighPortNumber: params.dstPort > 1024,
    isUncommonProtocol: params.protocol === 'RAW_IP',
  };
}

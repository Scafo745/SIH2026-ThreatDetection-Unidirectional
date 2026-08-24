/**
 * Calculates Shannon Entropy of a byte string or array (0.0 to 8.0 bits per byte).
 * - Plaintext / Structured ASCII: 3.5 to 5.2
 * - High Entropy (Encrypted Exfiltration / Steganography): 7.2 to 8.0
 * - Low Entropy (Padding / Null Bytes): < 2.0
 */
export function calculateShannonEntropy(data: string | Uint8Array): number {
  if (!data || data.length === 0) return 0;

  const len = data.length;
  const frequencies = new Map<number, number>();

  if (typeof data === 'string') {
    for (let i = 0; i < len; i++) {
      const code = data.charCodeAt(i) & 0xff;
      frequencies.set(code, (frequencies.get(code) || 0) + 1);
    }
  } else {
    for (let i = 0; i < len; i++) {
      const byte = data[i];
      frequencies.set(byte, (frequencies.get(byte) || 0) + 1);
    }
  }

  let entropy = 0;
  for (const count of frequencies.values()) {
    const probability = count / len;
    entropy -= probability * Math.log2(probability);
  }

  return Number(entropy.toFixed(3));
}

/**
 * Evaluates steganographic or payload tampering severity based on Shannon Entropy
 */
export function evaluatePayloadRisk(entropy: number, payloadLength: number): {
  riskScore: number;
  label: string;
  isAnomaly: boolean;
} {
  if (payloadLength === 0) {
    return { riskScore: 0, label: 'EMPTY_PAYLOAD', isAnomaly: false };
  }

  if (entropy > 7.6) {
    return {
      riskScore: 85,
      label: 'CRITICAL_HIGH_ENTROPY (Encrypted Steganography / Exfiltration)',
      isAnomaly: true,
    };
  } else if (entropy > 6.8 && payloadLength > 500) {
    return {
      riskScore: 60,
      label: 'SUSPICIOUS_HIGH_ENTROPY (Compressed Blob)',
      isAnomaly: true,
    };
  } else if (entropy < 1.0 && payloadLength > 200) {
    return {
      riskScore: 70,
      label: 'SUSPICIOUS_LOW_ENTROPY (ICMP Payload Padding Steganography)',
      isAnomaly: true,
    };
  }

  return {
    riskScore: 10,
    label: 'NORMAL_PLAINTEXT_STRUCTURE',
    isAnomaly: false,
  };
}

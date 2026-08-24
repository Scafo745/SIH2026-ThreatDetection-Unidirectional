import { DirectionalFlow, ThreatCategory } from '../types/threat';
import { classifyUnidirectionalFlow } from '../ai/threatClassifier';

const BENIGN_IPS = ['192.168.1.15', '192.168.1.42', '10.0.4.101', '172.16.0.88', '192.168.1.109'];
const DEFENSE_SERVER_IPS = ['10.0.1.10', '10.0.1.20', '10.0.2.50', '192.168.10.1'];
const ATTACKER_IPS = ['185.220.101.4', '45.154.255.88', '91.240.118.50', '198.51.100.77'];

export function generateSyntheticFlow(attackType?: ThreatCategory): DirectionalFlow {
  const isAttack = attackType && attackType !== 'BENIGN';
  const type = attackType || (Math.random() < 0.25 ? getRandomAttackType() : 'BENIGN');

  const now = Date.now();
  const timeString = new Date(now).toLocaleTimeString();
  const id = `flow-${now}-${Math.floor(Math.random() * 1000)}`;

  let srcIp = BENIGN_IPS[Math.floor(Math.random() * BENIGN_IPS.length)];
  let dstIp = DEFENSE_SERVER_IPS[Math.floor(Math.random() * DEFENSE_SERVER_IPS.length)];
  let srcPort = Math.floor(Math.random() * 30000) + 1024;
  let dstPort = [80, 443, 502, 514, 123, 53][Math.floor(Math.random() * 6)];
  let protocol: 'UDP' | 'TCP' | 'ICMP' | 'RAW_IP' | 'DNS' | 'MODBUS' = 'UDP';
  let packetCount = Math.floor(Math.random() * 50) + 5;
  let durationMs = Math.floor(Math.random() * 3000) + 200;
  let byteCount = packetCount * (Math.floor(Math.random() * 400) + 64);
  let payloadSample = 'SCADA_TELEMETRY_STATUS_OK_TEMP_24.5C_PRESSURE_101.3KPA';

  switch (type) {
    case 'DDOS_FLOOD':
      srcIp = ATTACKER_IPS[Math.floor(Math.random() * ATTACKER_IPS.length)];
      protocol = 'UDP';
      packetCount = Math.floor(Math.random() * 50000) + 15000;
      durationMs = Math.floor(Math.random() * 1500) + 300;
      byteCount = packetCount * 1250;
      payloadSample = 'FLOOD_PAYLOAD_SATURATION_NO_ACK_' + 'X'.repeat(200);
      break;

    case 'PORT_SCAN':
      srcIp = ATTACKER_IPS[Math.floor(Math.random() * ATTACKER_IPS.length)];
      dstPort = Math.floor(Math.random() * 65000) + 1;
      protocol = 'UDP';
      packetCount = Math.floor(Math.random() * 500) + 200;
      durationMs = Math.floor(Math.random() * 500) + 100;
      byteCount = packetCount * 64;
      payloadSample = 'PROBE_HEADER';
      break;

    case 'DATA_EXFILTRATION':
      srcIp = '192.168.1.105'; // Compromised internal host
      dstIp = '45.154.255.88';
      protocol = 'UDP';
      packetCount = Math.floor(Math.random() * 8000) + 2000;
      durationMs = Math.floor(Math.random() * 4000) + 1000;
      byteCount = packetCount * 1400;
      // High entropy string (simulating encrypted ZIP archive exfiltrated unidirectionally)
      payloadSample = '8fA#k9L!zP$2mN9@qR%7vT&1xW*4yU(3bC)8dE+9fG~0hI=2jK?4lM';
      break;

    case 'COVERT_CHANNEL':
      srcIp = '192.168.1.109';
      dstIp = '10.0.1.20';
      protocol = 'ICMP';
      packetCount = Math.floor(Math.random() * 300) + 50;
      durationMs = Math.floor(Math.random() * 5000) + 2000;
      byteCount = packetCount * 800; // Unusually large ICMP payload
      payloadSample = 'STEGANO_ICMP_KEY_EXCHANGE_RAW_BYTES_FF_A0_12_9B_44_C9';
      break;

    case 'MALWARE_BEACON':
      srcIp = '192.168.1.201';
      dstIp = '198.51.100.77';
      protocol = 'UDP';
      packetCount = Math.floor(Math.random() * 40) + 10;
      durationMs = 5000; // Fixed duration interval
      byteCount = packetCount * 320;
      payloadSample = 'C2_HEARTBEAT_BEACON_AGENT_ID_9901_ENCRYPTED_SIGNATURE';
      break;

    case 'PROTOCOL_ANOMALY':
      srcIp = ATTACKER_IPS[Math.floor(Math.random() * ATTACKER_IPS.length)];
      protocol = 'RAW_IP';
      packetCount = Math.floor(Math.random() * 200) + 50;
      durationMs = 800;
      byteCount = packetCount * 450;
      payloadSample = 'MALFORMED_HEADER_FLAGS_33_OPTION_INVALID';
      break;

    case 'BENIGN':
    default:
      protocol = Math.random() > 0.5 ? 'UDP' : 'MODBUS';
      break;
  }

  const classification = classifyUnidirectionalFlow({
    srcIp,
    dstIp,
    srcPort,
    dstPort,
    protocol,
    packetCount,
    byteCount,
    durationMs,
    payloadSample,
  });

  const durationSec = Math.max(durationMs / 1000, 0.001);
  const packetsPerSec = Math.round(packetCount / durationSec);
  const bytesPerSec = Math.round(byteCount / durationSec);

  // Generate Hex & ASCII representations for Hex Inspector
  const rawPayloadAscii = payloadSample;
  const rawPayloadHex = Array.from(payloadSample)
    .map(c => c.charCodeAt(0).toString(16).padStart(2, '0'))
    .join(' ');

  return {
    id,
    timestamp: now,
    timeString,
    srcIp,
    dstIp,
    srcPort,
    dstPort,
    protocol,
    packetCount,
    byteCount,
    durationMs,
    packetsPerSec,
    bytesPerSec,
    avgPacketSize: Math.round(byteCount / Math.max(packetCount, 1)),
    payloadEntropy: classification.xaiAttribution.find(x => x.featureName.includes('Entropy'))?.value 
      ? parseFloat(String(classification.xaiAttribution.find(x => x.featureName.includes('Entropy'))!.value).split(' ')[0])
      : 4.2,
    iatMeanMs: Number((durationMs / Math.max(packetCount, 1)).toFixed(2)),
    iatVarianceMs: type === 'DDOS_FLOOD' || type === 'MALWARE_BEACON' ? 0.002 : 14.5,
    headerAnomalyScore: type === 'PROTOCOL_ANOMALY' ? 0.85 : 0.05,
    riskScore: classification.riskScore,
    prediction: classification.prediction,
    severity: classification.severity,
    confidence: classification.confidence,
    rawPayloadHex,
    rawPayloadAscii,
    flaggedFeatures: classification.flaggedFeatures,
  };
}

function getRandomAttackType(): ThreatCategory {
  const types: ThreatCategory[] = [
    'DDOS_FLOOD',
    'PORT_SCAN',
    'DATA_EXFILTRATION',
    'COVERT_CHANNEL',
    'MALWARE_BEACON',
    'PROTOCOL_ANOMALY',
  ];
  return types[Math.floor(Math.random() * types.length)];
}

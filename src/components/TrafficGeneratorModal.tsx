import React from 'react';
import { X, Play, Zap, AlertTriangle, ShieldAlert, Radio, FileCode } from 'lucide-react';
import { ThreatCategory } from '../types/threat';

interface TrafficGeneratorModalProps {
  isOpen: boolean;
  onClose: () => void;
  onInject: (type: ThreatCategory) => void;
}

export const TrafficGeneratorModal: React.FC<TrafficGeneratorModalProps> = ({
  isOpen,
  onClose,
  onInject,
}) => {
  if (!isOpen) return null;

  const attackVectors: { type: ThreatCategory; title: string; desc: string; icon: any; color: string }[] = [
    {
      type: 'DDOS_FLOOD',
      title: 'Volumetric UDP DDoS Flood',
      desc: 'Simulates 50,000+ Pps high-rate unidirectional burst aimed at saturating diode receiver queue.',
      icon: Zap,
      color: 'border-rose-500/50 hover:bg-rose-950/40 text-cyber-neonRed',
    },
    {
      type: 'DATA_EXFILTRATION',
      title: 'Steganographic Data Exfiltration',
      desc: 'High Shannon entropy encrypted ZIP payload exfiltrated without return channel.',
      icon: ShieldAlert,
      color: 'border-purple-500/50 hover:bg-purple-950/40 text-purple-400',
    },
    {
      type: 'PORT_SCAN',
      title: 'Sequential Port Scanning Sweep',
      desc: 'Single source probing multiple target destination ports rapidly.',
      icon: AlertTriangle,
      color: 'border-amber-500/50 hover:bg-amber-950/40 text-cyber-neonYellow',
    },
    {
      type: 'COVERT_CHANNEL',
      title: 'ICMP Payload Steganography',
      desc: 'Abuse of ICMP echo datagrams carrying hidden sensitive key bytes.',
      icon: FileCode,
      color: 'border-cyan-500/50 hover:bg-cyan-950/40 text-cyber-accent',
    },
    {
      type: 'MALWARE_BEACON',
      title: 'Unidirectional C2 Malware Beaconing',
      desc: 'Periodic low-volume ping bursts with zero inter-arrival time variance.',
      icon: Radio,
      color: 'border-sky-500/50 hover:bg-sky-950/40 text-sky-300',
    },
    {
      type: 'BENIGN',
      title: 'Normal Industrial Modbus/UDP Telemetry',
      desc: 'Standard SCADA sensor data stream complying with baseline profiles.',
      icon: Play,
      color: 'border-emerald-500/50 hover:bg-emerald-950/40 text-cyber-neonGreen',
    },
  ];

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-md">
      <div className="bg-cyber-card border border-cyber-border rounded-2xl w-full max-w-2xl p-6 shadow-2xl relative">
        <button
          onClick={onClose}
          className="absolute top-4 right-4 text-slate-400 hover:text-white bg-slate-800 p-1.5 rounded-lg"
        >
          <X className="w-5 h-5" />
        </button>

        <div className="mb-6">
          <h2 className="text-xl font-extrabold text-white flex items-center space-x-2">
            <Play className="w-5 h-5 text-cyber-neonRed" />
            <span>SIH Synthetic Cyber Attack Generator</span>
          </h2>
          <p className="text-xs text-slate-400 font-mono mt-1">
            Inject realistic threat flows into the unidirectional IP detection pipeline for live demonstration.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {attackVectors.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.type}
                onClick={() => {
                  onInject(item.type);
                  onClose();
                }}
                className={`p-4 rounded-xl border bg-cyber-bg/80 text-left transition-all hover:scale-[1.02] flex items-start space-x-3 ${item.color}`}
              >
                <div className="p-2 rounded-lg bg-slate-900 border border-slate-800 mt-0.5">
                  <Icon className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-sm font-bold">{item.title}</h3>
                  <p className="text-[11px] text-slate-400 font-mono mt-1 leading-snug">
                    {item.desc}
                  </p>
                </div>
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
};

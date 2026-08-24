import React from 'react';
import { X, ShieldAlert, Cpu, FileCode, CheckCircle, AlertTriangle, ArrowRight, Lock } from 'lucide-react';
import { DirectionalFlow } from '../types/threat';

interface ThreatInspectorModalProps {
  flow: DirectionalFlow | null;
  onClose: () => void;
}

export const ThreatInspectorModal: React.FC<ThreatInspectorModalProps> = ({ flow, onClose }) => {
  if (!flow) return null;

  const isThreat = flow.prediction !== 'BENIGN';

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-md animate-fade-in">
      <div className="bg-cyber-card border border-cyber-border rounded-2xl w-full max-w-4xl max-h-[90vh] overflow-y-auto shadow-2xl relative p-6">
        {/* Close Button */}
        <button
          onClick={onClose}
          className="absolute top-4 right-4 text-slate-400 hover:text-white bg-slate-800 p-1.5 rounded-lg transition-colors"
        >
          <X className="w-5 h-5" />
        </button>

        {/* Modal Header */}
        <div className="flex items-center space-x-3 mb-6 pb-4 border-b border-cyber-border">
          <div className={`p-3 rounded-xl border ${
            isThreat 
              ? 'bg-rose-950/80 text-cyber-neonRed border-rose-500/50 shadow-[0_0_15px_rgba(255,0,85,0.3)]' 
              : 'bg-emerald-950/80 text-cyber-neonGreen border-emerald-500/50'
          }`}>
            <ShieldAlert className="w-6 h-6" />
          </div>

          <div>
            <div className="flex items-center space-x-3">
              <h2 className="text-xl font-extrabold text-white">
                Unidirectional Flow Deep-Dive Inspector
              </h2>
              <span className={`px-2.5 py-0.5 rounded text-xs font-bold border ${
                isThreat ? 'bg-rose-950 text-cyber-neonRed border-rose-500' : 'bg-emerald-950 text-cyber-neonGreen border-emerald-500'
              }`}>
                {flow.prediction} ({flow.severity})
              </span>
            </div>
            <p className="text-xs text-slate-400 font-mono mt-0.5">
              Flow ID: {flow.id} • Monitored at {flow.timeString}
            </p>
          </div>
        </div>

        {/* Grid Section 1: Flow Metadata */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-6">
          <div className="bg-cyber-bg p-3.5 rounded-xl border border-cyber-border/80">
            <span className="text-slate-400 text-xs font-mono block">Source Endpoint</span>
            <span className="text-sm font-bold text-cyber-accent font-mono block mt-1">
              {flow.srcIp}:{flow.srcPort}
            </span>
          </div>

          <div className="bg-cyber-bg p-3.5 rounded-xl border border-cyber-border/80">
            <span className="text-slate-400 text-xs font-mono block">Destination Target</span>
            <span className="text-sm font-bold text-slate-200 font-mono block mt-1">
              {flow.dstIp}:{flow.dstPort} ({flow.protocol})
            </span>
          </div>

          <div className="bg-cyber-bg p-3.5 rounded-xl border border-cyber-border/80">
            <span className="text-slate-400 text-xs font-mono block">AI Risk Confidence</span>
            <span className="text-sm font-bold text-cyber-neonGreen font-mono block mt-1">
              {flow.confidence}% Certainty
            </span>
          </div>
        </div>

        {/* Section 2: Raw Packet Hex & ASCII Inspector */}
        <div className="mb-6">
          <div className="flex items-center justify-between mb-2">
            <h3 className="text-sm font-bold text-white flex items-center space-x-2">
              <FileCode className="w-4 h-4 text-cyber-accent" />
              <span>Raw Unidirectional Packet Payload Hex & ASCII Inspector</span>
            </h3>
            <span className="text-xs font-mono text-cyan-400">
              Entropy: <strong>{flow.payloadEntropy} bits/byte</strong>
            </span>
          </div>

          <div className="bg-slate-950 p-4 rounded-xl border border-cyber-border font-mono text-xs overflow-x-auto space-y-2">
            <div>
              <span className="text-slate-500 block text-[10px] uppercase mb-1">HEX BYTE STREAM:</span>
              <p className="text-cyan-300 tracking-wider break-all leading-relaxed">
                {flow.rawPayloadHex || '00 45 00 02 c8 1a 40 00 40 11 7c a2 c0 a8 01 0f 0a 00 01 14'}
              </p>
            </div>
            <div className="pt-2 border-t border-slate-900">
              <span className="text-slate-500 block text-[10px] uppercase mb-1">DECODED ASCII STREAM:</span>
              <p className="text-slate-300 break-all leading-relaxed">
                {flow.rawPayloadAscii || 'SCADA_TELEMETRY_DATAGRAM'}
              </p>
            </div>
          </div>
        </div>

        {/* Section 3: Explainable AI (XAI) Feature Importance */}
        <div className="mb-6 bg-slate-900/60 p-4 rounded-xl border border-cyber-border/80">
          <h3 className="text-sm font-bold text-white flex items-center space-x-2 mb-3">
            <Cpu className="w-4 h-4 text-purple-400" />
            <span>Explainable AI (XAI) Decision Attribution</span>
          </h3>

          <div className="space-y-3">
            <div>
              <div className="flex justify-between text-xs font-mono mb-1">
                <span className="text-slate-300">Packet Rate: {flow.packetsPerSec.toLocaleString()} Pps</span>
                <span className={flow.packetsPerSec > 3000 ? 'text-cyber-neonRed font-bold' : 'text-slate-400'}>
                  {flow.packetsPerSec > 3000 ? 'ANOMALOUS BURST' : 'NORMAL'}
                </span>
              </div>
              <div className="w-full bg-slate-950 h-2 rounded-full overflow-hidden">
                <div 
                  className={`h-full ${flow.packetsPerSec > 3000 ? 'bg-cyber-neonRed' : 'bg-cyan-500'}`} 
                  style={{ width: `${Math.min((flow.packetsPerSec / 20000) * 100, 100)}%` }}
                ></div>
              </div>
            </div>

            <div>
              <div className="flex justify-between text-xs font-mono mb-1">
                <span className="text-slate-300">Shannon Entropy: {flow.payloadEntropy} bits/byte</span>
                <span className={flow.payloadEntropy > 7.5 ? 'text-cyber-neonRed font-bold' : 'text-slate-400'}>
                  {flow.payloadEntropy > 7.5 ? 'COVER STAGANOGRAPHY / EXFILTRATION' : 'PLAINTEXT'}
                </span>
              </div>
              <div className="w-full bg-slate-950 h-2 rounded-full overflow-hidden">
                <div 
                  className={`h-full ${flow.payloadEntropy > 7.5 ? 'bg-cyber-neonRed' : 'bg-emerald-500'}`} 
                  style={{ width: `${(flow.payloadEntropy / 8.0) * 100}%` }}
                ></div>
              </div>
            </div>

            <div>
              <div className="flex justify-between text-xs font-mono mb-1">
                <span className="text-slate-300">Inter-Arrival Time Variance: {flow.iatVarianceMs} ms²</span>
                <span className={flow.iatVarianceMs < 0.1 ? 'text-amber-400 font-bold' : 'text-slate-400'}>
                  {flow.iatVarianceMs < 0.1 ? 'ZERO VARIANCE (BOT FLOOD)' : 'VARIABLE'}
                </span>
              </div>
              <div className="w-full bg-slate-950 h-2 rounded-full overflow-hidden">
                <div 
                  className={`h-full ${flow.iatVarianceMs < 0.1 ? 'bg-amber-400' : 'bg-sky-500'}`} 
                  style={{ width: `${Math.min(flow.iatVarianceMs * 10, 100)}%` }}
                ></div>
              </div>
            </div>
          </div>
        </div>

        {/* Section 4: Recommended SOC Defense Actions */}
        <div className="bg-cyan-950/40 p-4 rounded-xl border border-cyan-500/30">
          <h3 className="text-xs font-bold text-cyber-accent uppercase tracking-wider mb-2 flex items-center space-x-1.5">
            <Lock className="w-4 h-4" />
            <span>Recommended Unidirectional Data Diode Mitigations</span>
          </h3>
          <ul className="text-xs text-slate-300 space-y-1.5 font-mono list-disc list-inside">
            {isThreat ? (
              <>
                <li>Activate Data Diode Optical Transmit Rate Limiting for source host {flow.srcIp}.</li>
                <li>Drop all UDP/ICMP datagrams exceeding 7.5 Shannon entropy bits at gateway receiver.</li>
                <li>Add host IP {flow.srcIp} to strict perimeter quarantine list.</li>
              </>
            ) : (
              <li>Flow complies with SCADA/industrial telemetry profiles. Allow continuous one-way pass.</li>
            )}
          </ul>
        </div>
      </div>
    </div>
  );
};

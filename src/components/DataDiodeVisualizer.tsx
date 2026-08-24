import React from 'react';
import { Radio, Lock, Zap, Shield, ArrowRight, CheckCircle2, AlertCircle } from 'lucide-react';
import { DataDiodeStatus } from '../types/threat';

interface DataDiodeVisualizerProps {
  status: DataDiodeStatus;
}

export const DataDiodeVisualizer: React.FC<DataDiodeVisualizerProps> = ({ status }) => {
  return (
    <div className="bg-cyber-card/90 border border-cyber-border rounded-xl p-6 shadow-2xl mb-6 relative overflow-hidden">
      {/* Glow Backdrop */}
      <div className="absolute top-0 right-1/4 w-96 h-96 bg-cyan-500/10 rounded-full blur-3xl pointer-events-none"></div>

      <div className="flex items-center justify-between mb-6">
        <div>
          <h2 className="text-lg font-extrabold text-white flex items-center space-x-2">
            <Radio className="w-5 h-5 text-cyber-accent animate-pulse" />
            <span>Unidirectional Optical Hardware Data Diode</span>
          </h2>
          <p className="text-xs text-slate-400 font-mono mt-0.5">
            Physical Simplex Air-Gap Architecture • Zero Reverse-Path TCP ACK Channel
          </p>
        </div>

        <div className="flex items-center space-x-4">
          <div className="flex items-center space-x-2 bg-slate-900/80 px-3 py-1.5 rounded-lg border border-slate-800">
            <span className="text-xs text-slate-400 font-mono">Diode Tx:</span>
            <span className="text-xs font-bold text-cyber-neonGreen flex items-center space-x-1">
              <CheckCircle2 className="w-3.5 h-3.5" />
              <span>{status.txStatus}</span>
            </span>
          </div>

          <div className="flex items-center space-x-2 bg-slate-900/80 px-3 py-1.5 rounded-lg border border-slate-800">
            <span className="text-xs text-slate-400 font-mono">Diode Rx:</span>
            <span className="text-xs font-bold text-cyber-neonGreen flex items-center space-x-1">
              <CheckCircle2 className="w-3.5 h-3.5" />
              <span>{status.rxStatus}</span>
            </span>
          </div>
        </div>
      </div>

      {/* Hardware Gateway Diagram */}
      <div className="grid grid-cols-1 md:grid-cols-7 gap-4 items-center bg-cyber-bg/90 p-6 rounded-xl border border-cyber-border/80">
        {/* Source Network (Tx) */}
        <div className="md:col-span-2 bg-slate-900/90 border border-slate-800 rounded-xl p-4 text-center relative shadow-lg">
          <div className="w-10 h-10 rounded-full bg-cyan-950/80 border border-cyan-500/40 text-cyber-accent flex items-center justify-center mx-auto mb-2">
            <Zap className="w-5 h-5" />
          </div>
          <h3 className="text-sm font-bold text-slate-200">Unfiltered Network Segment</h3>
          <p className="text-[11px] text-slate-400 font-mono mt-1">SCADA / Sensors / UDP Stream</p>
          <div className="mt-3 pt-3 border-t border-slate-800/80 flex justify-around text-xs font-mono">
            <div>
              <span className="text-slate-500 block text-[10px]">TX PACKETS</span>
              <span className="text-cyan-400 font-bold">{status.packetsTransmittedTotal.toLocaleString()}</span>
            </div>
            <div>
              <span className="text-slate-500 block text-[10px]">SPEED</span>
              <span className="text-sky-300 font-bold">{status.currentThroughputMbps.toFixed(1)} Mbps</span>
            </div>
          </div>
        </div>

        {/* Optical Data Diode (Center Hardware) */}
        <div className="md:col-span-3 bg-gradient-to-r from-cyan-950/40 via-blue-950/60 to-cyan-950/40 border border-cyber-accent/40 rounded-xl p-5 text-center relative shadow-[0_0_20px_rgba(0,240,255,0.15)]">
          <div className="absolute top-2 right-3">
            <span className="text-[10px] font-mono text-cyber-accent font-bold uppercase tracking-widest bg-cyan-950 px-2 py-0.5 rounded border border-cyber-accent/30">
              PHYSICAL DIODE
            </span>
          </div>

          <div className="flex items-center justify-center space-x-6 my-2">
            {/* Tx Laser */}
            <div className="text-center">
              <div className="w-8 h-8 rounded-full bg-rose-950/80 border border-rose-500/60 text-cyber-neonRed flex items-center justify-center mx-auto mb-1 shadow-[0_0_10px_rgba(255,0,85,0.4)]">
                <Radio className="w-4 h-4 animate-ping" />
              </div>
              <span className="text-[10px] font-mono text-slate-400">LED Laser Transmitter</span>
            </div>

            {/* Light Beam Pulse */}
            <div className="flex-1 relative h-3 bg-slate-950 rounded-full overflow-hidden border border-cyan-500/30">
              <div className="absolute inset-0 bg-gradient-to-r from-rose-500 via-cyan-400 to-emerald-400 animate-diode-flow"></div>
            </div>

            {/* Rx Photodiode */}
            <div className="text-center">
              <div className="w-8 h-8 rounded-full bg-emerald-950/80 border border-emerald-500/60 text-cyber-neonGreen flex items-center justify-center mx-auto mb-1 shadow-[0_0_10px_rgba(0,255,136,0.4)]">
                <Shield className="w-4 h-4" />
              </div>
              <span className="text-[10px] font-mono text-slate-400">Photodiode Receiver</span>
            </div>
          </div>

          {/* Unidirectional Security Guarantee Banner */}
          <div className="mt-4 pt-3 border-t border-cyan-500/20 flex items-center justify-center space-x-2 text-xs text-cyber-accent font-mono">
            <Lock className="w-3.5 h-3.5 text-cyber-accent" />
            <span>OPTICAL ONE-WAY ISOLATION — REVERSE BACK CHANNEL IMPOSSIBLE</span>
          </div>
        </div>

        {/* Destination Air-Gapped SOC (Rx) */}
        <div className="md:col-span-2 bg-slate-900/90 border border-slate-800 rounded-xl p-4 text-center relative shadow-lg">
          <div className="w-10 h-10 rounded-full bg-emerald-950/80 border border-emerald-500/40 text-cyber-neonGreen flex items-center justify-center mx-auto mb-2">
            <Shield className="w-5 h-5" />
          </div>
          <h3 className="text-sm font-bold text-slate-200">Air-Gapped SOC Center</h3>
          <p className="text-[11px] text-slate-400 font-mono mt-1">AI FlowSentinel Inspection Engine</p>
          <div className="mt-3 pt-3 border-t border-slate-800/80 flex justify-around text-xs font-mono">
            <div>
              <span className="text-slate-500 block text-[10px]">THREATS BLOCKED</span>
              <span className="text-cyber-neonRed font-bold">{status.threatsBlockedTotal}</span>
            </div>
            <div>
              <span className="text-slate-500 block text-[10px]">BUFFER LOAD</span>
              <span className="text-amber-400 font-bold">{status.bufferUsagePercent}%</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

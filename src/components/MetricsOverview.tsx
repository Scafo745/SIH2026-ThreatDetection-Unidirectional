import React from 'react';
import { ShieldCheck, AlertTriangle, Radio, Gauge, Cpu, Activity } from 'lucide-react';
import { DataDiodeStatus, DirectionalFlow } from '../types/threat';

interface MetricsOverviewProps {
  flows: DirectionalFlow[];
  diodeStatus: DataDiodeStatus;
}

export const MetricsOverview: React.FC<MetricsOverviewProps> = ({ flows, diodeStatus }) => {
  const totalFlows = flows.length;
  const threatFlows = flows.filter(f => f.prediction !== 'BENIGN');
  const criticalCount = flows.filter(f => f.severity === 'CRITICAL').length;
  const threatRate = totalFlows > 0 ? ((threatFlows.length / totalFlows) * 100).toFixed(1) : '0.0';

  const maxRisk = flows.length > 0 ? Math.max(...flows.slice(-20).map(f => f.riskScore)) : 0;
  
  let riskLabel = 'SECURE / NORMAL';
  let riskBadgeColor = 'bg-emerald-950/80 text-cyber-neonGreen border-emerald-500/50 shadow-[0_0_12px_rgba(0,255,136,0.3)]';
  if (maxRisk > 85) {
    riskLabel = 'CRITICAL ATTACK DETECTED';
    riskBadgeColor = 'bg-rose-950/90 text-cyber-neonRed border-rose-500/60 shadow-[0_0_15px_rgba(255,0,85,0.4)] animate-pulse';
  } else if (maxRisk > 50) {
    riskLabel = 'ELEVATED ANOMALY';
    riskBadgeColor = 'bg-amber-950/80 text-cyber-neonYellow border-amber-500/50 shadow-[0_0_12px_rgba(255,170,0,0.3)]';
  }

  return (
    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-4 mb-6">
      {/* 1. Total Directional Flows */}
      <div className="bg-cyber-card/80 backdrop-blur border border-cyber-border rounded-xl p-4 shadow-lg flex items-center justify-between hover:border-cyber-accent/40 transition-all">
        <div>
          <p className="text-xs font-medium text-slate-400 uppercase tracking-wider font-mono">
            Directional Flows
          </p>
          <div className="flex items-baseline space-x-2 mt-1">
            <span className="text-2xl font-extrabold text-white font-mono">
              {totalFlows.toLocaleString()}
            </span>
            <span className="text-[11px] text-cyan-400 font-semibold">Live Monitored</span>
          </div>
        </div>
        <div className="w-10 h-10 rounded-lg bg-cyan-950/60 border border-cyan-500/30 flex items-center justify-center text-cyber-accent">
          <Activity className="w-5 h-5" />
        </div>
      </div>

      {/* 2. Cyber Threat Alerts */}
      <div className="bg-cyber-card/80 backdrop-blur border border-cyber-border rounded-xl p-4 shadow-lg flex items-center justify-between hover:border-rose-500/40 transition-all">
        <div>
          <p className="text-xs font-medium text-slate-400 uppercase tracking-wider font-mono">
            Identified Threats
          </p>
          <div className="flex items-baseline space-x-2 mt-1">
            <span className="text-2xl font-extrabold text-cyber-neonRed font-mono">
              {threatFlows.length}
            </span>
            <span className="text-[11px] text-rose-400 font-semibold">
              ({threatRate}% Rate)
            </span>
          </div>
        </div>
        <div className="w-10 h-10 rounded-lg bg-rose-950/60 border border-rose-500/30 flex items-center justify-center text-cyber-neonRed">
          <AlertTriangle className="w-5 h-5" />
        </div>
      </div>

      {/* 3. Optical Link Diode Integrity */}
      <div className="bg-cyber-card/80 backdrop-blur border border-cyber-border rounded-xl p-4 shadow-lg flex items-center justify-between hover:border-emerald-500/40 transition-all">
        <div>
          <p className="text-xs font-medium text-slate-400 uppercase tracking-wider font-mono">
            Diode Link Integrity
          </p>
          <div className="flex items-baseline space-x-2 mt-1">
            <span className="text-2xl font-extrabold text-cyber-neonGreen font-mono">
              {diodeStatus.opticalLinkIntegrity}%
            </span>
            <span className="text-[11px] text-emerald-400 font-semibold">Simplex Isolated</span>
          </div>
        </div>
        <div className="w-10 h-10 rounded-lg bg-emerald-950/60 border border-emerald-500/30 flex items-center justify-center text-cyber-neonGreen">
          <Radio className="w-5 h-5" />
        </div>
      </div>

      {/* 4. Live Bandwidth Throughput */}
      <div className="bg-cyber-card/80 backdrop-blur border border-cyber-border rounded-xl p-4 shadow-lg flex items-center justify-between hover:border-sky-500/40 transition-all">
        <div>
          <p className="text-xs font-medium text-slate-400 uppercase tracking-wider font-mono">
            Unidirectional Speed
          </p>
          <div className="flex items-baseline space-x-2 mt-1">
            <span className="text-2xl font-extrabold text-sky-400 font-mono">
              {diodeStatus.currentThroughputMbps.toFixed(1)}
            </span>
            <span className="text-[11px] text-sky-300 font-semibold">Mbps</span>
          </div>
        </div>
        <div className="w-10 h-10 rounded-lg bg-sky-950/60 border border-sky-500/30 flex items-center justify-center text-sky-400">
          <Gauge className="w-5 h-5" />
        </div>
      </div>

      {/* 5. System Threat Risk Level */}
      <div className="bg-cyber-card/80 backdrop-blur border border-cyber-border rounded-xl p-4 shadow-lg flex flex-col justify-between hover:border-purple-500/40 transition-all">
        <p className="text-xs font-medium text-slate-400 uppercase tracking-wider font-mono">
          AI Risk Sentinel Score
        </p>
        <div className="flex items-center justify-between mt-1">
          <span className="text-xl font-extrabold text-white font-mono">{maxRisk}/100</span>
          <span className={`px-2.5 py-1 rounded-md text-[10px] font-extrabold border ${riskBadgeColor}`}>
            {riskLabel}
          </span>
        </div>
      </div>
    </div>
  );
};

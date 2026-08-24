import React from 'react';
import { Cpu, CheckCircle, BarChart3, Zap, Shield, Sparkles } from 'lucide-react';
import { ModelMetrics } from '../types/threat';

interface AIModelAnalyticsProps {
  metrics: ModelMetrics;
}

export const AIModelAnalytics: React.FC<AIModelAnalyticsProps> = ({ metrics }) => {
  const featureImportances = [
    { name: 'Shannon Payload Entropy', weight: 38, desc: 'Detects encrypted steganography & exfiltration' },
    { name: 'Packet Rate (Pps)', weight: 28, desc: 'Identifies volumetric DDoS floods' },
    { name: 'Inter-Arrival Time (IAT) Variance', weight: 18, desc: 'Flags automated bot floods & beaconing' },
    { name: 'Header & Option Anomaly Score', weight: 11, desc: 'Detects malformed packets & ICMP abuse' },
    { name: 'Byte Volume Ratio (Bps)', weight: 5, desc: 'Evaluates abnormal outbound transfers' },
  ];

  return (
    <div className="bg-cyber-card/90 border border-cyber-border rounded-xl p-6 shadow-2xl mb-6">
      <div className="flex items-center justify-between mb-6 pb-4 border-b border-cyber-border">
        <div>
          <h2 className="text-lg font-extrabold text-white flex items-center space-x-2">
            <Cpu className="w-5 h-5 text-purple-400" />
            <span>AI Model Architecture & Machine Learning Metrics</span>
          </h2>
          <p className="text-xs text-slate-400 font-mono mt-0.5">
            Trained on CIC-IDS2017 & CSE-CIC-IDS2018 Unidirectional Flow Datasets
          </p>
        </div>

        <div className="flex items-center space-x-2 bg-purple-950/60 border border-purple-500/40 px-3 py-1.5 rounded-lg text-xs font-mono text-purple-300">
          <Sparkles className="w-4 h-4 text-purple-400 animate-spin" />
          <span>Random Forest + Isolation Forest Pipeline</span>
        </div>
      </div>

      {/* Grid 1: Key Performance Metrics Cards */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-4 mb-6">
        <div className="bg-cyber-bg p-4 rounded-xl border border-cyber-border/80 text-center">
          <span className="text-[11px] font-mono text-slate-400 uppercase">Model Accuracy</span>
          <p className="text-2xl font-extrabold text-cyber-neonGreen font-mono mt-1">
            {(metrics.accuracy * 100).toFixed(1)}%
          </p>
        </div>

        <div className="bg-cyber-bg p-4 rounded-xl border border-cyber-border/80 text-center">
          <span className="text-[11px] font-mono text-slate-400 uppercase">Precision Rate</span>
          <p className="text-2xl font-extrabold text-cyan-400 font-mono mt-1">
            {(metrics.precision * 100).toFixed(1)}%
          </p>
        </div>

        <div className="bg-cyber-bg p-4 rounded-xl border border-cyber-border/80 text-center">
          <span className="text-[11px] font-mono text-slate-400 uppercase">Recall Rate</span>
          <p className="text-2xl font-extrabold text-sky-400 font-mono mt-1">
            {(metrics.recall * 100).toFixed(1)}%
          </p>
        </div>

        <div className="bg-cyber-bg p-4 rounded-xl border border-cyber-border/80 text-center">
          <span className="text-[11px] font-mono text-slate-400 uppercase">F1-Score</span>
          <p className="text-2xl font-extrabold text-purple-400 font-mono mt-1">
            {(metrics.f1Score * 100).toFixed(1)}%
          </p>
        </div>

        <div className="bg-cyber-bg p-4 rounded-xl border border-cyber-border/80 text-center">
          <span className="text-[11px] font-mono text-slate-400 uppercase">Inference Speed</span>
          <p className="text-2xl font-extrabold text-emerald-400 font-mono mt-1">
            {metrics.inferenceLatencyMs} ms
          </p>
        </div>
      </div>

      {/* Grid 2: Confusion Matrix & Feature Importance */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Confusion Matrix */}
        <div className="bg-cyber-bg/90 p-5 rounded-xl border border-cyber-border/80">
          <h3 className="text-sm font-bold text-white mb-3 flex items-center space-x-2">
            <BarChart3 className="w-4 h-4 text-cyber-accent" />
            <span>Multi-Class Confusion Matrix</span>
          </h3>

          <div className="grid grid-cols-2 gap-3 text-center font-mono text-xs">
            <div className="bg-emerald-950/40 border border-emerald-500/30 p-4 rounded-xl">
              <span className="text-slate-400 block text-[10px]">TRUE BENIGN</span>
              <span className="text-xl font-extrabold text-cyber-neonGreen mt-1 block">
                {metrics.confusionMatrix.trueBenign.toLocaleString()}
              </span>
              <span className="text-[10px] text-emerald-400">Correct Normal</span>
            </div>

            <div className="bg-rose-950/40 border border-rose-500/30 p-4 rounded-xl">
              <span className="text-slate-400 block text-[10px]">FALSE THREAT</span>
              <span className="text-xl font-extrabold text-rose-400 mt-1 block">
                {metrics.confusionMatrix.falseThreat}
              </span>
              <span className="text-[10px] text-rose-300">False Positives</span>
            </div>

            <div className="bg-amber-950/40 border border-amber-500/30 p-4 rounded-xl">
              <span className="text-slate-400 block text-[10px]">FALSE BENIGN</span>
              <span className="text-xl font-extrabold text-amber-400 mt-1 block">
                {metrics.confusionMatrix.falseBenign}
              </span>
              <span className="text-[10px] text-amber-300">False Negatives</span>
            </div>

            <div className="bg-cyan-950/40 border border-cyan-500/30 p-4 rounded-xl">
              <span className="text-slate-400 block text-[10px]">TRUE THREAT</span>
              <span className="text-xl font-extrabold text-cyber-accent mt-1 block">
                {metrics.confusionMatrix.trueThreat.toLocaleString()}
              </span>
              <span className="text-[10px] text-cyan-300">Correct Threats</span>
            </div>
          </div>
        </div>

        {/* Feature Importance Attribution */}
        <div className="bg-cyber-bg/90 p-5 rounded-xl border border-cyber-border/80">
          <h3 className="text-sm font-bold text-white mb-3 flex items-center space-x-2">
            <Zap className="w-4 h-4 text-cyan-400" />
            <span>Unidirectional Feature Attribution Weight</span>
          </h3>

          <div className="space-y-3 font-mono text-xs">
            {featureImportances.map((item, idx) => (
              <div key={idx}>
                <div className="flex justify-between text-slate-300 mb-1">
                  <span>{item.name}</span>
                  <span className="font-bold text-cyber-accent">{item.weight}%</span>
                </div>
                <div className="w-full bg-slate-950 h-2 rounded-full overflow-hidden border border-slate-800">
                  <div
                    className="h-full bg-gradient-to-r from-cyan-500 to-purple-500"
                    style={{ width: `${item.weight}%` }}
                  ></div>
                </div>
                <span className="text-[10px] text-slate-500 block mt-0.5">{item.desc}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};

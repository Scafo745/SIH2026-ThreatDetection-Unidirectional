import React from 'react';
import { X, FileText, Printer, ShieldAlert, CheckCircle } from 'lucide-react';
import { DirectionalFlow, ModelMetrics } from '../types/threat';
import { exportSOCIncidentReport } from '../utils/pdfExporter';

interface IncidentReportModalProps {
  isOpen: boolean;
  onClose: () => void;
  flows: DirectionalFlow[];
  metrics: ModelMetrics;
}

export const IncidentReportModal: React.FC<IncidentReportModalProps> = ({
  isOpen,
  onClose,
  flows,
  metrics,
}) => {
  if (!isOpen) return null;

  const threats = flows.filter(f => f.prediction !== 'BENIGN');

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-md">
      <div className="bg-cyber-card border border-cyber-border rounded-2xl w-full max-w-3xl p-6 shadow-2xl relative max-h-[85vh] overflow-y-auto">
        <button
          onClick={onClose}
          className="absolute top-4 right-4 text-slate-400 hover:text-white bg-slate-800 p-1.5 rounded-lg"
        >
          <X className="w-5 h-5" />
        </button>

        <div className="mb-6 pb-4 border-b border-cyber-border flex items-center justify-between">
          <div>
            <h2 className="text-xl font-extrabold text-white flex items-center space-x-2">
              <FileText className="w-5 h-5 text-cyber-accent" />
              <span>Executive SOC Threat Audit & Compliance Report</span>
            </h2>
            <p className="text-xs text-slate-400 font-mono mt-1">
              Smart India Hackathon (SIH 2026) | Unidirectional Security Architecture
            </p>
          </div>

          <button
            onClick={() => exportSOCIncidentReport(flows, metrics)}
            className="px-4 py-2 rounded-lg bg-cyber-accent text-slate-950 font-bold text-xs flex items-center space-x-2 shadow-[0_0_15px_rgba(0,240,255,0.4)] hover:opacity-90 transition-all"
          >
            <Printer className="w-4 h-4" />
            <span>Print / Save PDF Report</span>
          </button>
        </div>

        {/* Audit Report Content Preview */}
        <div className="space-y-4 font-mono text-xs text-slate-300">
          <div className="bg-cyber-bg p-4 rounded-xl border border-cyber-border">
            <h3 className="text-sm font-bold text-white mb-2">1. System Summary</h3>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
              <div>
                <span className="text-slate-400 text-[10px] block">MONITORED FLOWS</span>
                <span className="text-base font-bold text-white">{flows.length}</span>
              </div>
              <div>
                <span className="text-slate-400 text-[10px] block">DETECTED THREATS</span>
                <span className="text-base font-bold text-cyber-neonRed">{threats.length}</span>
              </div>
              <div>
                <span className="text-slate-400 text-[10px] block">MODEL ACCURACY</span>
                <span className="text-base font-bold text-cyber-neonGreen">
                  {(metrics.accuracy * 100).toFixed(1)}%
                </span>
              </div>
              <div>
                <span className="text-slate-400 text-[10px] block">DIODE ISOLATION</span>
                <span className="text-base font-bold text-cyan-400">100% OPTICAL</span>
              </div>
            </div>
          </div>

          <div className="bg-cyber-bg p-4 rounded-xl border border-cyber-border">
            <h3 className="text-sm font-bold text-white mb-2">2. Threat Breakdown</h3>
            {threats.length === 0 ? (
              <p className="text-slate-500">No threat incidents recorded during this session.</p>
            ) : (
              <div className="space-y-2">
                {threats.slice(0, 5).map(t => (
                  <div key={t.id} className="p-2.5 rounded bg-slate-900 border border-slate-800 flex justify-between items-center">
                    <div>
                      <span className="font-bold text-cyber-neonRed">{t.prediction}</span>
                      <span className="text-slate-400 ml-2">from {t.srcIp} to {t.dstIp}</span>
                    </div>
                    <span className="px-2 py-0.5 rounded bg-rose-950 text-rose-300 font-bold border border-rose-500/40">
                      {t.riskScore}% Risk
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

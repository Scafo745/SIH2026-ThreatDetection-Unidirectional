import React from 'react';
import { 
  ShieldAlert, 
  Activity, 
  Radio, 
  Cpu, 
  Download, 
  Play, 
  Upload, 
  Zap, 
  FileText 
} from 'lucide-react';
import { DataDiodeStatus } from '../types/threat';

interface NavbarProps {
  diodeStatus: DataDiodeStatus;
  activeTab: 'STREAM' | 'DIODE' | 'ANALYTICS';
  setActiveTab: (tab: 'STREAM' | 'DIODE' | 'ANALYTICS') => void;
  onOpenGenerator: () => void;
  onOpenPcapUploader: () => void;
  onOpenReport: () => void;
  isSimulating: boolean;
  setIsSimulating: (val: boolean) => void;
}

export const Navbar: React.FC<NavbarProps> = ({
  diodeStatus,
  activeTab,
  setActiveTab,
  onOpenGenerator,
  onOpenPcapUploader,
  onOpenReport,
  isSimulating,
  setIsSimulating,
}) => {
  return (
    <header className="bg-cyber-card/90 backdrop-blur-md border-b border-cyber-border sticky top-0 z-40 px-6 py-3.5 flex flex-wrap items-center justify-between shadow-2xl">
      {/* Brand & Title */}
      <div className="flex items-center space-x-3.5">
        <div className="relative flex items-center justify-center w-11 h-11 rounded-xl bg-gradient-to-br from-cyan-500/20 to-blue-600/20 border border-cyber-accent/40 shadow-[0_0_15px_rgba(0,240,255,0.3)]">
          <ShieldAlert className="w-6 h-6 text-cyber-accent animate-pulse" />
          <span className="absolute -top-1 -right-1 flex h-3 w-3">
            <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-cyber-neonGreen opacity-75"></span>
            <span className="relative inline-flex rounded-full h-3 w-3 bg-cyber-neonGreen"></span>
          </span>
        </div>

        <div>
          <div className="flex items-center space-x-2">
            <h1 className="text-xl font-extrabold tracking-wider bg-gradient-to-r from-cyan-400 via-sky-300 to-blue-500 bg-clip-text text-transparent">
              FLOWSENTINEL AI
            </h1>
            <span className="px-2 py-0.5 text-[10px] font-bold tracking-widest uppercase bg-cyan-950/80 text-cyber-accent border border-cyber-accent/40 rounded">
              SIH 2026
            </span>
          </div>
          <p className="text-xs text-slate-400 font-mono flex items-center space-x-1.5">
            <span>Unidirectional IP Threat Detection Engine</span>
            <span>•</span>
            <span className="text-cyber-neonGreen font-semibold">Data Diode Protected</span>
          </p>
        </div>
      </div>

      {/* Navigation Tabs */}
      <nav className="flex items-center space-x-1.5 bg-cyber-bg/80 p-1.5 rounded-xl border border-cyber-border">
        <button
          onClick={() => setActiveTab('STREAM')}
          className={`flex items-center space-x-2 px-4 py-2 rounded-lg text-xs font-semibold transition-all duration-200 ${
            activeTab === 'STREAM'
              ? 'bg-gradient-to-r from-cyan-500/30 to-blue-600/30 text-cyber-accent border border-cyber-accent/50 shadow-[0_0_10px_rgba(0,240,255,0.2)]'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
          }`}
        >
          <Activity className="w-4 h-4" />
          <span>Live Traffic Ticker</span>
        </button>

        <button
          onClick={() => setActiveTab('DIODE')}
          className={`flex items-center space-x-2 px-4 py-2 rounded-lg text-xs font-semibold transition-all duration-200 ${
            activeTab === 'DIODE'
              ? 'bg-gradient-to-r from-cyan-500/30 to-blue-600/30 text-cyber-accent border border-cyber-accent/50 shadow-[0_0_10px_rgba(0,240,255,0.2)]'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
          }`}
        >
          <Radio className="w-4 h-4" />
          <span>Optical Gateway</span>
        </button>

        <button
          onClick={() => setActiveTab('ANALYTICS')}
          className={`flex items-center space-x-2 px-4 py-2 rounded-lg text-xs font-semibold transition-all duration-200 ${
            activeTab === 'ANALYTICS'
              ? 'bg-gradient-to-r from-cyan-500/30 to-blue-600/30 text-cyber-accent border border-cyber-accent/50 shadow-[0_0_10px_rgba(0,240,255,0.2)]'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
          }`}
        >
          <Cpu className="w-4 h-4" />
          <span>AI & XAI Model Metrics</span>
        </button>
      </nav>

      {/* Action Buttons & Status Indicators */}
      <div className="flex items-center space-x-3">
        {/* Simulation Toggle */}
        <button
          onClick={() => setIsSimulating(!isSimulating)}
          className={`flex items-center space-x-1.5 px-3.5 py-1.5 rounded-lg text-xs font-bold transition-all ${
            isSimulating
              ? 'bg-emerald-950/80 text-cyber-neonGreen border border-emerald-500/50 shadow-[0_0_10px_rgba(0,255,136,0.2)]'
              : 'bg-slate-800/60 text-slate-400 border border-slate-700'
          }`}
        >
          <Zap className={`w-3.5 h-3.5 ${isSimulating ? 'animate-bounce text-cyber-neonGreen' : ''}`} />
          <span>{isSimulating ? 'STREAM LIVE' : 'PAUSED'}</span>
        </button>

        {/* Synthetic Attack Trigger */}
        <button
          onClick={onOpenGenerator}
          className="flex items-center space-x-1.5 px-3.5 py-1.5 rounded-lg text-xs font-bold bg-gradient-to-r from-red-600/30 to-pink-600/30 text-cyber-neonRed border border-cyber-neonRed/50 hover:bg-cyber-neonRed/20 transition-all shadow-[0_0_12px_rgba(255,0,85,0.25)]"
        >
          <Play className="w-3.5 h-3.5 fill-current" />
          <span>Inject Threat</span>
        </button>

        {/* Upload PCAP */}
        <button
          onClick={onOpenPcapUploader}
          className="flex items-center space-x-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-cyber-bg border border-cyber-border hover:border-cyber-accent text-slate-300 transition-all"
        >
          <Upload className="w-3.5 h-3.5 text-cyber-accent" />
          <span>Parse PCAP</span>
        </button>

        {/* Export Defense Report */}
        <button
          onClick={onOpenReport}
          className="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-950/80 text-cyber-accent border border-cyber-accent/40 hover:bg-cyan-900/50 transition-all"
        >
          <FileText className="w-3.5 h-3.5" />
          <span>Export Audit</span>
        </button>
      </div>
    </header>
  );
};

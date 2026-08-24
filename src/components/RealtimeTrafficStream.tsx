import React, { useState } from 'react';
import { 
  Activity, 
  Search, 
  Filter, 
  Eye, 
  AlertOctagon, 
  CheckCircle, 
  ShieldAlert, 
  Radio,
  FileCode
} from 'lucide-react';
import { DirectionalFlow, ThreatCategory } from '../types/threat';

interface RealtimeTrafficStreamProps {
  flows: DirectionalFlow[];
  onInspectFlow: (flow: DirectionalFlow) => void;
}

export const RealtimeTrafficStream: React.FC<RealtimeTrafficStreamProps> = ({ flows, onInspectFlow }) => {
  const [filterCategory, setFilterCategory] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');

  const filteredFlows = flows.filter(flow => {
    const matchesCategory = filterCategory === 'ALL' || 
      (filterCategory === 'THREATS_ONLY' ? flow.prediction !== 'BENIGN' : flow.prediction === filterCategory);
    
    const matchesSearch = 
      flow.srcIp.includes(searchQuery) ||
      flow.dstIp.includes(searchQuery) ||
      flow.protocol.toLowerCase().includes(searchQuery.toLowerCase()) ||
      flow.prediction.toLowerCase().includes(searchQuery.toLowerCase());

    return matchesCategory && matchesSearch;
  });

  const getSeverityBadge = (flow: DirectionalFlow) => {
    switch (flow.severity) {
      case 'CRITICAL':
        return (
          <span className="px-2.5 py-1 rounded-md text-[10px] font-extrabold bg-rose-950/80 text-cyber-neonRed border border-rose-500/60 flex items-center space-x-1 shadow-[0_0_10px_rgba(255,0,85,0.3)]">
            <AlertOctagon className="w-3 h-3" />
            <span>CRITICAL</span>
          </span>
        );
      case 'HIGH':
        return (
          <span className="px-2.5 py-1 rounded-md text-[10px] font-extrabold bg-amber-950/80 text-cyber-neonYellow border border-amber-500/60 flex items-center space-x-1">
            <ShieldAlert className="w-3 h-3" />
            <span>HIGH</span>
          </span>
        );
      case 'MEDIUM':
        return (
          <span className="px-2.5 py-1 rounded-md text-[10px] font-semibold bg-purple-950/80 text-purple-300 border border-purple-500/50">
            <span>MEDIUM</span>
          </span>
        );
      case 'BENIGN':
      default:
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-semibold bg-emerald-950/60 text-cyber-neonGreen border border-emerald-500/30 flex items-center space-x-1">
            <CheckCircle className="w-3 h-3" />
            <span>BENIGN</span>
          </span>
        );
    }
  };

  return (
    <div className="bg-cyber-card/90 border border-cyber-border rounded-xl p-5 shadow-2xl">
      {/* Table Header Controls */}
      <div className="flex flex-wrap items-center justify-between gap-4 mb-4">
        <div className="flex items-center space-x-2">
          <Activity className="w-5 h-5 text-cyber-accent animate-pulse" />
          <h2 className="text-base font-extrabold text-white">Live Unidirectional Flow Stream</h2>
          <span className="text-xs text-slate-400 font-mono">({filteredFlows.length} flows)</span>
        </div>

        {/* Filters & Search */}
        <div className="flex flex-wrap items-center space-x-3">
          {/* Search Box */}
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="Search IP, Protocol..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="bg-cyber-bg border border-cyber-border rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyber-accent w-48 font-mono"
            />
          </div>

          {/* Filter Dropdown */}
          <div className="flex items-center space-x-1 bg-cyber-bg border border-cyber-border rounded-lg p-1">
            <Filter className="w-3.5 h-3.5 text-slate-400 ml-1.5" />
            <select
              value={filterCategory}
              onChange={(e) => setFilterCategory(e.target.value)}
              className="bg-transparent text-xs text-slate-300 font-mono focus:outline-none pr-2 cursor-pointer"
            >
              <option value="ALL">All Flows</option>
              <option value="THREATS_ONLY">Threats Only 🚨</option>
              <option value="DDOS_FLOOD">DDoS Floods</option>
              <option value="DATA_EXFILTRATION">Data Exfiltration</option>
              <option value="PORT_SCAN">Port Scans</option>
              <option value="COVERT_CHANNEL">Covert Channels</option>
              <option value="MALWARE_BEACON">Malware Beacons</option>
              <option value="BENIGN">Benign Only</option>
            </select>
          </div>
        </div>
      </div>

      {/* Live Flow Table */}
      <div className="overflow-x-auto rounded-lg border border-cyber-border/80 max-h-[500px] overflow-y-auto">
        <table className="w-full text-left font-mono text-xs">
          <thead className="bg-slate-900/90 text-slate-400 sticky top-0 z-10 border-b border-cyber-border">
            <tr>
              <th className="py-3 px-3">Timestamp</th>
              <th className="py-3 px-3">Source IP → Destination IP</th>
              <th className="py-3 px-3">Protocol</th>
              <th className="py-3 px-3">Pps / Bps</th>
              <th className="py-3 px-3">Payload Entropy</th>
              <th className="py-3 px-3">AI Prediction</th>
              <th className="py-3 px-3">Risk Score</th>
              <th className="py-3 px-3 text-right">Inspect Hex</th>
            </tr>
          </thead>

          <tbody className="divide-y divide-cyber-border/40 bg-cyber-bg/40">
            {filteredFlows.length === 0 ? (
              <tr>
                <td colSpan={8} className="py-8 text-center text-slate-500 font-mono">
                  No directional flows matching current filter criteria.
                </td>
              </tr>
            ) : (
              filteredFlows.map((flow) => {
                const isThreat = flow.prediction !== 'BENIGN';
                return (
                  <tr
                    key={flow.id}
                    className={`transition-colors hover:bg-slate-800/40 ${
                      isThreat ? 'bg-rose-950/20 hover:bg-rose-950/40' : ''
                    }`}
                  >
                    {/* Timestamp */}
                    <td className="py-2.5 px-3 text-slate-400 whitespace-nowrap">
                      {flow.timeString}
                    </td>

                    {/* Source -> Destination IP */}
                    <td className="py-2.5 px-3 font-semibold text-slate-200 whitespace-nowrap">
                      <span className={isThreat ? 'text-cyber-neonRed' : 'text-cyan-400'}>
                        {flow.srcIp}:{flow.srcPort}
                      </span>
                      <span className="text-slate-500 mx-1.5">→</span>
                      <span className="text-slate-300">{flow.dstIp}:{flow.dstPort}</span>
                    </td>

                    {/* Protocol */}
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span className="px-2 py-0.5 rounded bg-slate-800 text-sky-400 font-bold border border-slate-700">
                        {flow.protocol}
                      </span>
                    </td>

                    {/* Packets/sec & Bytes/sec */}
                    <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap">
                      <div>{flow.packetsPerSec.toLocaleString()} Pps</div>
                      <div className="text-[10px] text-slate-500">{(flow.bytesPerSec / 1024).toFixed(1)} KB/s</div>
                    </td>

                    {/* Shannon Entropy */}
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span className={`font-bold ${flow.payloadEntropy > 7.5 ? 'text-cyber-neonRed' : 'text-slate-300'}`}>
                        {flow.payloadEntropy} bits
                      </span>
                    </td>

                    {/* Prediction Badge */}
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <div className="flex items-center space-x-2">
                        {getSeverityBadge(flow)}
                        <span className="font-bold text-slate-200">{flow.prediction}</span>
                      </div>
                    </td>

                    {/* Risk Score */}
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <div className="w-16 bg-slate-800 h-2 rounded-full overflow-hidden border border-slate-700">
                        <div
                          className={`h-full ${
                            flow.riskScore > 80 ? 'bg-cyber-neonRed' : flow.riskScore > 50 ? 'bg-amber-400' : 'bg-cyber-neonGreen'
                          }`}
                          style={{ width: `${flow.riskScore}%` }}
                        ></div>
                      </div>
                      <span className="text-[10px] font-bold text-slate-400">{flow.riskScore}%</span>
                    </td>

                    {/* Inspect Button */}
                    <td className="py-2.5 px-3 text-right whitespace-nowrap">
                      <button
                        onClick={() => onInspectFlow(flow)}
                        className="px-2.5 py-1 rounded bg-cyan-950/80 hover:bg-cyan-900/90 text-cyber-accent border border-cyber-accent/40 font-semibold text-[11px] inline-flex items-center space-x-1 transition-all"
                      >
                        <FileCode className="w-3 h-3" />
                        <span>Inspect</span>
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};

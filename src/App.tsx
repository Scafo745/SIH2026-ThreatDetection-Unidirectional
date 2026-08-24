import React, { useState, useEffect } from 'react';
import { Navbar } from './components/Navbar';
import { MetricsOverview } from './components/MetricsOverview';
import { DataDiodeVisualizer } from './components/DataDiodeVisualizer';
import { RealtimeTrafficStream } from './components/RealtimeTrafficStream';
import { ThreatInspectorModal } from './components/ThreatInspectorModal';
import { AIModelAnalytics } from './components/AIModelAnalytics';
import { TrafficGeneratorModal } from './components/TrafficGeneratorModal';
import { PcapUploader } from './components/PcapUploader';
import { IncidentReportModal } from './components/IncidentReportModal';

import { DirectionalFlow, DataDiodeStatus, ModelMetrics, ThreatCategory } from './types/threat';
import { generateSyntheticFlow } from './utils/trafficSimulator';

export function App() {
  const [activeTab, setActiveTab] = useState<'STREAM' | 'DIODE' | 'ANALYTICS'>('STREAM');
  const [flows, setFlows] = useState<DirectionalFlow[]>([]);
  const [isSimulating, setIsSimulating] = useState<boolean>(true);

  // Modals
  const [inspectedFlow, setInspectedFlow] = useState<DirectionalFlow | null>(null);
  const [isGeneratorOpen, setIsGeneratorOpen] = useState<boolean>(false);
  const [isPcapOpen, setIsPcapOpen] = useState<boolean>(false);
  const [isReportOpen, setIsReportOpen] = useState<boolean>(false);

  // Diode Status & Metrics
  const [diodeStatus, setDiodeStatus] = useState<DataDiodeStatus>({
    txStatus: 'ONLINE',
    rxStatus: 'ONLINE',
    opticalLinkIntegrity: 99.8,
    bufferUsagePercent: 18,
    packetsTransmittedTotal: 125430,
    threatsBlockedTotal: 42,
    currentThroughputMbps: 45.2,
  });

  const [metrics] = useState<ModelMetrics>({
    accuracy: 0.994,
    precision: 0.989,
    recall: 0.991,
    f1Score: 0.990,
    rocAuc: 0.998,
    confusionMatrix: {
      trueBenign: 11982,
      falseBenign: 14,
      trueThreat: 558,
      falseThreat: 8,
    },
    inferenceLatencyMs: 1.15,
  });

  // Initialize initial seed flows
  useEffect(() => {
    const initialFlows: DirectionalFlow[] = [];
    for (let i = 0; i < 15; i++) {
      initialFlows.push(generateSyntheticFlow(i % 5 === 0 ? 'DDOS_FLOOD' : 'BENIGN'));
    }
    setFlows(initialFlows);
  }, []);

  // Live Traffic Simulation Loop
  useEffect(() => {
    if (!isSimulating) return;

    const interval = setInterval(() => {
      const newFlow = generateSyntheticFlow();
      setFlows(prev => [newFlow, ...prev.slice(0, 199)]); // Keep latest 200 flows

      setDiodeStatus(prev => {
        const isThreat = newFlow.prediction !== 'BENIGN';
        return {
          ...prev,
          packetsTransmittedTotal: prev.packetsTransmittedTotal + newFlow.packetCount,
          threatsBlockedTotal: isThreat ? prev.threatsBlockedTotal + 1 : prev.threatsBlockedTotal,
          currentThroughputMbps: Number((30 + Math.random() * 25 + (isThreat ? 40 : 0)).toFixed(1)),
          bufferUsagePercent: isThreat ? Math.min(prev.bufferUsagePercent + 5, 95) : Math.max(prev.bufferUsagePercent - 2, 12),
        };
      });
    }, 1200);

    return () => clearInterval(interval);
  }, [isSimulating]);

  // Inject specific synthetic threat flow
  const handleInjectThreat = (type: ThreatCategory) => {
    const threatFlow = generateSyntheticFlow(type);
    setFlows(prev => [threatFlow, ...prev]);

    setDiodeStatus(prev => ({
      ...prev,
      threatsBlockedTotal: prev.threatsBlockedTotal + 1,
      currentThroughputMbps: 98.4,
      bufferUsagePercent: 88,
    }));
  };

  // Ingest PCAP parsed flows
  const handlePcapParsed = (newFlows: DirectionalFlow[]) => {
    setFlows(prev => [...newFlows, ...prev]);
  };

  return (
    <div className="min-h-screen bg-cyber-bg text-slate-100 flex flex-col font-sans selection:bg-cyber-accent selection:text-slate-950">
      {/* Top SOC Navbar */}
      <Navbar
        diodeStatus={diodeStatus}
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        onOpenGenerator={() => setIsGeneratorOpen(true)}
        onOpenPcapUploader={() => setIsPcapOpen(true)}
        onOpenReport={() => setIsReportOpen(true)}
        isSimulating={isSimulating}
        setIsSimulating={setIsSimulating}
      />

      {/* Main Dashboard Layout */}
      <main className="flex-1 max-w-7xl w-full mx-auto p-4 md:p-6 space-y-6">
        {/* Top Key Metrics Overview Cards */}
        <MetricsOverview flows={flows} diodeStatus={diodeStatus} />

        {/* Tab 1: Live Traffic Stream Ticker */}
        {activeTab === 'STREAM' && (
          <div className="space-y-6">
            <DataDiodeVisualizer status={diodeStatus} />
            <RealtimeTrafficStream flows={flows} onInspectFlow={(flow) => setInspectedFlow(flow)} />
          </div>
        )}

        {/* Tab 2: Optical Gateway Diagram */}
        {activeTab === 'DIODE' && (
          <div className="space-y-6">
            <DataDiodeVisualizer status={diodeStatus} />
            <RealtimeTrafficStream flows={flows} onInspectFlow={(flow) => setInspectedFlow(flow)} />
          </div>
        )}

        {/* Tab 3: AI & XAI Analytics */}
        {activeTab === 'ANALYTICS' && (
          <AIModelAnalytics metrics={metrics} />
        )}
      </main>

      {/* Modals */}
      <ThreatInspectorModal flow={inspectedFlow} onClose={() => setInspectedFlow(null)} />
      <TrafficGeneratorModal
        isOpen={isGeneratorOpen}
        onClose={() => setIsGeneratorOpen(false)}
        onInject={handleInjectThreat}
      />
      <PcapUploader
        isOpen={isPcapOpen}
        onClose={() => setIsPcapOpen(false)}
        onPcapParsed={handlePcapParsed}
      />
      <IncidentReportModal
        isOpen={isReportOpen}
        onClose={() => setIsReportOpen(false)}
        flows={flows}
        metrics={metrics}
      />
    </div>
  );
}

export default App;

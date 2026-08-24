import React, { useState } from 'react';
import { X, Upload, FileCheck, AlertCircle } from 'lucide-react';
import { parsePcapFileBuffer } from '../utils/pcapReader';
import { DirectionalFlow } from '../types/threat';

interface PcapUploaderProps {
  isOpen: boolean;
  onClose: () => void;
  onPcapParsed: (flows: DirectionalFlow[]) => void;
}

export const PcapUploader: React.FC<PcapUploaderProps> = ({ isOpen, onClose, onPcapParsed }) => {
  const [isProcessing, setIsProcessing] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  if (!isOpen) return null;

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setIsProcessing(true);
    setErrorMsg(null);

    try {
      const buffer = await file.arrayBuffer();
      const flows = parsePcapFileBuffer(buffer, file.name);
      onPcapParsed(flows);
      setIsProcessing(false);
      onClose();
    } catch (err: any) {
      setErrorMsg(err.message || 'Failed to parse PCAP file.');
      setIsProcessing(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-md">
      <div className="bg-cyber-card border border-cyber-border rounded-2xl w-full max-w-lg p-6 shadow-2xl relative">
        <button
          onClick={onClose}
          className="absolute top-4 right-4 text-slate-400 hover:text-white bg-slate-800 p-1.5 rounded-lg"
        >
          <X className="w-5 h-5" />
        </button>

        <div className="mb-6">
          <h2 className="text-xl font-extrabold text-white flex items-center space-x-2">
            <Upload className="w-5 h-5 text-cyber-accent" />
            <span>PCAP / Network Trace Ingestion</span>
          </h2>
          <p className="text-xs text-slate-400 font-mono mt-1">
            Upload custom network capture (.pcap / .pcapng) files to extract unidirectional flow features.
          </p>
        </div>

        {/* Drag and Drop Zone */}
        <label className="border-2 border-dashed border-cyber-border hover:border-cyber-accent rounded-xl p-8 flex flex-col items-center justify-center cursor-pointer transition-all bg-cyber-bg/50">
          <Upload className="w-10 h-10 text-cyber-accent mb-3 animate-bounce" />
          <span className="text-sm font-bold text-slate-200">Click to Browse or Drag PCAP File</span>
          <span className="text-xs text-slate-400 font-mono mt-1">Supports Wireshark .pcap & .pcapng files</span>

          <input
            type="file"
            accept=".pcap,.pcapng,.cap"
            onChange={handleFileUpload}
            className="hidden"
          />
        </label>

        {isProcessing && (
          <div className="mt-4 p-3 rounded-lg bg-cyan-950/80 border border-cyan-500/40 text-xs font-mono text-cyan-300 flex items-center justify-center space-x-2">
            <FileCheck className="w-4 h-4 animate-spin" />
            <span>Extracting Directional Flow Features & Payload Entropy...</span>
          </div>
        )}

        {errorMsg && (
          <div className="mt-4 p-3 rounded-lg bg-rose-950/80 border border-rose-500/40 text-xs font-mono text-rose-300 flex items-center space-x-2">
            <AlertCircle className="w-4 h-4" />
            <span>{errorMsg}</span>
          </div>
        )}
      </div>
    </div>
  );
};

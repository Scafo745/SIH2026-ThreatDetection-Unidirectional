import { DirectionalFlow, ModelMetrics } from '../types/threat';

export function exportSOCIncidentReport(flows: DirectionalFlow[], metrics: ModelMetrics) {
  const threats = flows.filter(f => f.prediction !== 'BENIGN');
  const criticalThreats = threats.filter(f => f.severity === 'CRITICAL');
  const highThreats = threats.filter(f => f.severity === 'HIGH');
  const dateStr = new Date().toLocaleString();

  const reportHtml = `
  <!DOCTYPE html>
  <html>
  <head>
    <title>SIH 2026 - Executive SOC Defense Threat Audit Report</title>
    <style>
      body { font-family: 'Segoe UI', Arial, sans-serif; background: #0b0f19; color: #e2e8f0; margin: 0; padding: 40px; }
      .header { border-bottom: 2px solid #00f0ff; padding-bottom: 20px; margin-bottom: 30px; display: flex; justify-content: space-between; align-items: center; }
      .title { font-size: 24px; font-weight: bold; color: #00f0ff; letter-spacing: 1px; }
      .subtitle { font-size: 14px; color: #94a3b8; margin-top: 5px; }
      .badge { background: rgba(0, 240, 255, 0.15); color: #00f0ff; border: 1px solid #00f0ff; padding: 4px 12px; border-radius: 4px; font-weight: bold; font-size: 12px; }
      .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 15px; margin-bottom: 30px; }
      .card { background: #131b2e; border: 1px solid #1e293b; border-radius: 8px; padding: 15px; }
      .card-val { font-size: 22px; font-weight: bold; margin-top: 5px; }
      .critical { color: #ff0055; }
      .high { color: #ffaa00; }
      .benign { color: #00ff88; }
      table { width: 100%; border-collapse: collapse; margin-top: 20px; font-size: 13px; }
      th, td { border: 1px solid #1e293b; padding: 10px; text-align: left; }
      th { background: #1a233a; color: #00f0ff; }
      tr:nth-child(even) { background: #0f1626; }
      .section-title { font-size: 18px; font-weight: bold; color: #fff; margin-top: 30px; border-left: 4px solid #00f0ff; padding-left: 10px; }
      .footer { margin-top: 50px; border-top: 1px solid #1e293b; pt: 20px; font-size: 12px; color: #64748b; text-align: center; }
    </style>
  </head>
  <body>
    <div class="header">
      <div>
        <div class="title">FLOWSENTINEL AI — UNIDIRECTIONAL THREAT INCIDENT REPORT</div>
        <div class="subtitle">Smart India Hackathon (SIH 2026) | Defense & Industrial Security Defense Unit</div>
      </div>
      <div class="badge">CONFIDENTIAL / DEFENSE AUDIT</div>
    </div>

    <div class="subtitle">Report Generated: ${dateStr}</div>

    <div class="section-title">1. Executive Summary & Flow Metrics</div>
    <div class="grid" style="margin-top: 15px;">
      <div class="card">
        <div style="color: #94a3b8; font-size: 12px;">Total Directional Flows</div>
        <div class="card-val">${flows.length}</div>
      </div>
      <div class="card">
        <div style="color: #94a3b8; font-size: 12px;">Cyber Threats Identified</div>
        <div class="card-val critical">${threats.length}</div>
      </div>
      <div class="card">
        <div style="color: #94a3b8; font-size: 12px;">Critical / High Severity</div>
        <div class="card-val high">${criticalThreats.length + highThreats.length}</div>
      </div>
      <div class="card">
        <div style="color: #94a3b8; font-size: 12px;">AI Model Accuracy / ROC-AUC</div>
        <div class="card-val benign">${(metrics.accuracy * 100).toFixed(1)}% / ${metrics.rocAuc}</div>
      </div>
    </div>

    <div class="section-title">2. Critical Threat Alert Deep-Dive</div>
    <table>
      <thead>
        <tr>
          <th>Time</th>
          <th>Source IP</th>
          <th>Destination IP</th>
          <th>Protocol</th>
          <th>Threat Category</th>
          <th>Severity</th>
          <th>Payload Entropy</th>
          <th>Risk Score</th>
        </tr>
      </thead>
      <tbody>
        ${threats.length === 0 ? '<tr><td colspan="8" style="text-align: center; color: #94a3b8;">No threat incidents recorded in current session.</td></tr>' : ''}
        ${threats.map(t => `
          <tr>
            <td>${t.timeString}</td>
            <td><strong>${t.srcIp}</strong></td>
            <td>${t.dstIp}:${t.dstPort}</td>
            <td>${t.protocol}</td>
            <td><strong style="color: ${t.severity === 'CRITICAL' ? '#ff0055' : '#ffaa00'}">${t.prediction}</strong></td>
            <td><span class="${t.severity.toLowerCase()}">${t.severity}</span></td>
            <td>${t.payloadEntropy} bits/byte</td>
            <td><strong>${t.riskScore}%</strong></td>
          </tr>
        `).join('')}
      </tbody>
    </table>

    <div class="section-title">3. Unidirectional Data Diode Defense Actions</div>
    <div style="background: #131b2e; border: 1px solid #1e293b; padding: 15px; border-radius: 8px; margin-top: 15px;">
      <ul>
        <li><strong>Physical Hardware Optical Isolation:</strong> Optical transmitter active. Zero reverse-path TCP ACK packets permitted.</li>
        <li><strong>Buffer Saturation Defense:</strong> Rate-limiting queues triggered for sources exceeding 5,000 Pps.</li>
        <li><strong>Steganography Mitigation:</strong> Payload entropy inspection active for ICMP and UDP raw datagrams.</li>
      </ul>
    </div>

    <div class="footer">
      FlowSentinel AI Sentinel Engine | Unidirectional IP Security Framework | SIH 2026
    </div>

    <script>
      window.onload = function() { window.print(); }
    </script>
  </body>
  </html>
  `;

  const printWindow = window.open('', '_blank');
  if (printWindow) {
    printWindow.document.write(reportHtml);
    printWindow.document.close();
  }
}

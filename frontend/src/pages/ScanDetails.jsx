import { useState, useEffect, useRef } from 'react';
import { ArrowLeft, Activity, ShieldAlert, CheckCircle, Terminal } from 'lucide-react';

export default function ScanDetails({ scanId, onBack }) {
  const [scan, setScan] = useState(null);
  const logsEndRef = useRef(null);

  useEffect(() => {
    const fetchScan = () => {
      fetch(`http://localhost:8000/api/scans/${scanId}/status`)
        .then(res => res.json())
        .then(data => setScan(data))
        .catch(console.error);
    };
    
    fetchScan();
    const interval = setInterval(fetchScan, 1000);
    return () => clearInterval(interval);
  }, [scanId]);

  useEffect(() => {
    if (logsEndRef.current) {
      logsEndRef.current.scrollIntoView({ behavior: 'smooth' });
    }
  }, [scan?.logs]);

  if (!scan || scan.error) return <div className="page-description">Loading scan details...</div>;

  const calculateRiskScore = (vulns) => {
    if (!vulns) return 0;
    return vulns.reduce((score, v) => {
      if (v.severity === 'Critical') return score + 10;
      if (v.severity === 'High') return score + 5;
      if (v.severity === 'Medium') return score + 2;
      return score + 1;
    }, 0);
  };

  return (
    <div className="animate-fade-in">
      <button onClick={onBack} className="glass-button secondary" style={{marginBottom: '24px', padding: '8px 16px', fontSize: '14px'}}>
        <ArrowLeft size={16} /> Back to Dashboard
      </button>

      <div style={{display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '24px'}}>
        <div>
          <h1 style={{marginBottom: '4px'}}>{scan.target}</h1>
          <div className="page-description" style={{margin: 0, textTransform: 'capitalize'}}>{scan.platform} Security Assessment</div>
        </div>
        <div style={{textAlign: 'right'}}>
          <div style={{fontSize: '14px', color: 'var(--text-muted)'}}>Status</div>
          <div style={{display: 'flex', alignItems: 'center', gap: '8px', fontSize: '18px', fontWeight: '600', color: scan.status === 'completed' ? 'var(--accent)' : 'var(--warning)'}}>
            {scan.status === 'completed' ? <CheckCircle size={20} /> : <Activity size={20} />}
            {scan.status === 'completed' ? 'Completed' : `Running ${scan.progress}%`}
          </div>
          {scan.status === 'completed' && (
            <div style={{marginTop: '4px', fontSize: '14px'}}>
              <span style={{color: 'var(--text-muted)'}}>Risk Score: </span>
              <span style={{fontWeight: '700', color: calculateRiskScore(scan.vulnerabilities) > 15 ? 'var(--danger)' : calculateRiskScore(scan.vulnerabilities) > 5 ? 'var(--warning)' : 'var(--accent)'}}>
                {calculateRiskScore(scan.vulnerabilities)}
              </span>
            </div>
          )}
        </div>
      </div>

      <div className="dashboard-grid" style={{gridTemplateColumns: '1.5fr 1fr'}}>
        {/* Terminal/Logs */}
        <div className="glass-panel" style={{display: 'flex', flexDirection: 'column'}}>
          <h3 style={{display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '16px', color: 'white'}}>
            <Terminal size={18} /> Operation Logs
          </h3>
          <div style={{background: '#050505', borderRadius: '8px', padding: '16px', flex: 1, minHeight: '350px', maxHeight: '450px', overflowY: 'auto', fontFamily: 'monospace', fontSize: '13px', border: '1px solid rgba(255,255,255,0.1)'}}>
            {(scan.logs || []).map((log, idx) => (
              <div key={idx} style={{marginBottom: '8px', color: log.includes('[VULNERABLE]') ? '#fca5a5' : log.includes('[SAFE]') ? '#6ee7b7' : '#94a3b8'}}>
                <span style={{color: '#6366f1'}}>&gt;</span> {log}
              </div>
            ))}
            {scan.status === 'running' && (
              <div style={{color: '#94a3b8', animation: 'pulse 1.5s infinite'}}>
                <span style={{color: '#6366f1'}}>&gt;</span> Scanning in progress...
              </div>
            )}
            <div ref={logsEndRef} />
          </div>
        </div>

        {/* Vulnerabilities summary for this scan */}
        <div className="glass-panel" style={{display: 'flex', flexDirection: 'column'}}>
          <h3 style={{display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '16px', color: 'white'}}>
            <ShieldAlert size={18} /> Findings
          </h3>
          <div style={{display: 'flex', flexDirection: 'column', gap: '12px', flex: 1, overflowY: 'auto', maxHeight: '450px'}}>
            {!scan.vulnerabilities || scan.vulnerabilities.length === 0 ? (
              <div style={{color: 'var(--text-muted)', fontSize: '14px'}}>No issues found yet.</div>
            ) : (
              scan.vulnerabilities.map((v, i) => (
                <div key={i} style={{padding: '16px', background: 'rgba(0,0,0,0.2)', borderRadius: '8px', borderLeft: `4px solid ${v.severity === 'Critical' ? 'var(--danger)' : v.severity === 'High' ? 'var(--warning)' : v.severity === 'Medium' ? '#3b82f6' : 'var(--accent)'}`, display: 'flex', flexDirection: 'column', gap: '8px'}}>
                  <div style={{display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start'}}>
                    <div style={{fontWeight: '600', fontSize: '16px', color: 'white'}}>{v.title}</div>
                    <span className={`badge ${v.severity.toLowerCase()}`} style={{fontSize: '10px'}}>{v.severity}</span>
                  </div>
                  <div style={{fontSize: '14px', color: 'rgba(255,255,255,0.8)', lineHeight: '1.5', whiteSpace: 'pre-wrap'}}>{v.description}</div>
                  <div style={{fontSize: '13px', color: 'var(--accent)', background: 'rgba(16,185,129,0.1)', padding: '8px', borderRadius: '4px'}}>
                    <strong>Remediation: </strong>{v.solution}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

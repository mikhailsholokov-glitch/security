import { useState, useEffect } from 'react';
import { Terminal, Globe, Smartphone, CheckCircle } from 'lucide-react';

export default function Vulnerabilities() {
  const [scans, setScans] = useState([]);

  useEffect(() => {
    fetch('http://localhost:8000/api/scans')
      .then(res => res.json())
      .then(data => setScans(data))
      .catch(err => console.error(err));
  }, []);

  const scansWithVulns = scans.filter(s => s.status === 'completed' && s.vulnerabilities && s.vulnerabilities.length > 0);
  const emptyScans = scans.filter(s => s.status === 'completed' && (!s.vulnerabilities || s.vulnerabilities.length === 0));

  return (
    <div className="animate-fade-in">
      <h1>Vulnerability Reports</h1>
      <p className="page-description">Security findings organized by target projects and assets.</p>

      {scans.length === 0 ? (
        <div className="glass-panel" style={{textAlign: 'center', color: 'var(--text-muted)'}}>
           No scans have been completed yet.
        </div>
      ) : (
        <div style={{display: 'flex', flexDirection: 'column', gap: '32px'}}>
          
          {scansWithVulns.map(scan => (
            <div key={scan.id} className="glass-panel" style={{padding: '0', overflow: 'hidden'}}>
              {/* Site Header */}
              <div style={{background: 'rgba(0,0,0,0.3)', padding: '20px 24px', borderBottom: '1px solid var(--border-glass)', display: 'flex', alignItems: 'center', gap: '16px'}}>
                {scan.platform === 'web' ? <Globe size={28} color="var(--primary)" /> : <Smartphone size={28} color="var(--accent)" />}
                <div>
                  <h2 style={{fontSize: '20px', fontWeight: '600', color: 'white', margin: 0}}>{scan.target}</h2>
                  <div style={{fontSize: '14px', color: 'var(--text-muted)', textTransform: 'capitalize'}}>{scan.platform} Platform &bull; {scan.vulnerabilities.length} Issues Found</div>
                </div>
              </div>
              
              {/* Vulnerabilities List */}
              <div style={{padding: '24px', display: 'flex', flexDirection: 'column', gap: '20px'}}>
                {scan.vulnerabilities.map((v, idx) => (
                  <div key={idx} style={{borderLeft: `4px solid ${v.severity === 'Critical' ? 'var(--danger)' : v.severity === 'High' ? 'var(--warning)' : v.severity === 'Medium' ? 'var(--primary)' : 'var(--accent)'}`, paddingLeft: '16px'}}>
                    <div style={{display: 'flex', alignItems: 'center', gap: '12px', marginBottom: '8px'}}>
                      <h3 style={{fontSize: '18px', fontWeight: '600', color: 'white'}}>{v.title}</h3>
                      <span className={`badge ${v.severity.toLowerCase()}`}>{v.severity}</span>
                    </div>
                    
                    <div style={{background: 'rgba(0,0,0,0.2)', padding: '12px', borderRadius: '8px', marginBottom: '12px'}}>
                      <p style={{color: '#e2e8f0', lineHeight: '1.5', margin: 0}}>{v.description}</p>
                    </div>

                    <div style={{background: 'rgba(16, 185, 129, 0.1)', border: '1px solid rgba(16, 185, 129, 0.2)', padding: '12px', borderRadius: '8px'}}>
                      <h4 style={{fontSize: '13px', color: 'var(--accent)', marginBottom: '4px', margin: 0, display: 'flex', alignItems: 'center', gap: '6px'}}>
                        <Terminal size={14} /> Remediation
                      </h4>
                      <p style={{color: '#e2e8f0', lineHeight: '1.5', margin: 0, marginTop: '4px'}}>{v.solution}</p>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          ))}

          {/* Secure Sites section */}
          {emptyScans.length > 0 && (
            <div className="glass-panel">
              <h3 style={{color: 'var(--accent)', marginBottom: '16px'}}>Secure Targets (0 Issues)</h3>
              <div style={{display: 'flex', flexWrap: 'wrap', gap: '12px'}}>
                {emptyScans.map(scan => (
                  <div key={scan.id} style={{background: 'rgba(0,0,0,0.2)', padding: '8px 16px', borderRadius: '20px', fontSize: '14px', color: 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: '8px'}}>
                    <CheckCircle size={14} color="var(--accent)" /> {scan.target}
                  </div>
                ))}
              </div>
            </div>
          )}
          
        </div>
      )}
    </div>
  );
}

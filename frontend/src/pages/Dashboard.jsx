import { useState, useEffect } from 'react';
import { ShieldAlert, CheckCircle, Activity, Smartphone, Globe } from 'lucide-react';

export default function Dashboard({ onScanClick }) {
  const [scans, setScans] = useState([]);

  useEffect(() => {
    const fetchScans = () => {
      fetch('http://localhost:8000/api/scans')
        .then(res => res.json())
        .then(data => setScans(data))
        .catch(err => console.error(err));
    };

    fetchScans();
    const interval = setInterval(fetchScans, 2000); // Poll for updates
    return () => clearInterval(interval);
  }, []);

  const totalVulnerabilities = scans.reduce((acc, scan) => acc + (scan.vulnerabilities?.length || 0), 0);
  const criticalVulnerabilities = scans.reduce((acc, scan) => acc + (scan.vulnerabilities?.filter(v => v.severity === 'Critical')?.length || 0), 0);
  const activeScans = scans.filter(s => s.status === 'running').length;

  return (
    <div className="animate-fade-in">
      <h1>Security Overview</h1>
      <p className="page-description">Monitor your application security posture across all platforms.</p>
      
      <div className="dashboard-grid" style={{gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))'}}>
        <div className="glass-panel">
          <div style={{display: 'flex', justifyContent: 'space-between', color: 'var(--text-muted)'}}>
            <span>Total Scans</span>
            <Activity size={20} color="var(--primary)" />
          </div>
          <div className="stat-value">{scans.length}</div>
        </div>
        
        <div className="glass-panel">
          <div style={{display: 'flex', justifyContent: 'space-between', color: 'var(--text-muted)'}}>
            <span>Active Operations</span>
            <Activity size={20} color="var(--accent)" />
          </div>
          <div className="stat-value">{activeScans}</div>
        </div>

        <div className="glass-panel">
          <div style={{display: 'flex', justifyContent: 'space-between', color: 'var(--text-muted)'}}>
            <span>Vulnerabilities Found</span>
            <ShieldAlert size={20} color="var(--warning)" />
          </div>
          <div className="stat-value">{totalVulnerabilities}</div>
        </div>

        <div className="glass-panel">
          <div style={{display: 'flex', justifyContent: 'space-between', color: 'var(--text-muted)'}}>
            <span>Critical Issues</span>
            <ShieldAlert size={20} color="var(--danger)" />
          </div>
          <div className="stat-value" style={{color: 'var(--danger)'}}>{criticalVulnerabilities}</div>
        </div>
      </div>

      <h2>Recent Scans</h2>
      <div style={{marginTop: '16px', display: 'flex', flexDirection: 'column', gap: '16px'}}>
        {scans.length === 0 ? (
          <div className="glass-panel" style={{textAlign: 'center', color: 'var(--text-muted)'}}>
             No scans performed yet. Start a new scan to see results.
          </div>
        ) : (
          scans.slice().reverse().map(scan => (
            <div key={scan.id} onClick={() => onScanClick && onScanClick(scan.id)} className="glass-panel" style={{display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '16px 24px', cursor: 'pointer', transition: 'all 0.2s ease'}}>
              <div style={{display: 'flex', alignItems: 'center', gap: '16px'}}>
                {scan.platform === 'web' ? <Globe size={24} color="var(--primary)" /> : <Smartphone size={24} color="var(--accent)" />}
                <div>
                  <div style={{fontWeight: '600', color: 'white', textTransform: 'capitalize'}}>{scan.platform} Scan</div>
                  <div style={{fontSize: '14px', color: 'var(--text-muted)'}}>{scan.target}</div>
                </div>
              </div>
              
              <div style={{display: 'flex', alignItems: 'center', gap: '32px'}}>
                {scan.status === 'running' && (
                  <div style={{width: '150px'}}>
                    <div style={{fontSize: '12px', color: 'var(--text-muted)', marginBottom: '4px'}}>Progress</div>
                    <div className="progress-bg" style={{marginTop: 0, height: '4px'}}>
                      <div className="progress-fill" style={{width: `${scan.progress}%`}}></div>
                    </div>
                  </div>
                )}
                <div>
                  <div style={{fontSize: '12px', color: 'var(--text-muted)', marginBottom: '4px'}}>Status</div>
                  <div style={{display: 'flex', alignItems: 'center', gap: '6px', fontSize: '14px', fontWeight: '500', color: scan.status === 'completed' ? 'var(--accent)' : 'var(--warning)'}}>
                    {scan.status === 'completed' ? <CheckCircle size={14} /> : <Activity size={14} />}
                    {scan.status === 'completed' ? 'Completed' : `Running (${scan.progress}%)`}
                  </div>
                </div>
                <div>
                   <div style={{fontSize: '12px', color: 'var(--text-muted)', marginBottom: '4px'}}>Findings</div>
                   <span className="badge critical">{scan.vulnerabilities?.length || 0} Issues</span>
                </div>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

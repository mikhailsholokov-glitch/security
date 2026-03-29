import { useState, useEffect } from 'react';
import { Download, FileText, Calendar, Trash2 } from 'lucide-react';
import jsPDF from 'jspdf';
import autoTable from 'jspdf-autotable';

export default function Reports() {
  const [scans, setScans] = useState([]);

  const fetchScans = () => {
    fetch('http://localhost:8000/api/scans')
      .then(res => res.json())
      .then(data => setScans(data.filter(s => s.status === 'completed')))
      .catch(console.error);
  };

  useEffect(() => {
    fetchScans();
  }, []);

  const handleDelete = async (id) => {
    if(window.confirm('Are you sure you want to delete this report?')) {
      await fetch(`http://localhost:8000/api/scans/${id}`, { method: 'DELETE' });
      fetchScans();
    }
  };

  const handleExport = (scan) => {
    const doc = new jsPDF();
    
    // Add SecPure Header
    doc.setFontSize(22);
    doc.setTextColor(41, 128, 185); // A nice blue color for the brand
    doc.text("SecPure Security Report", 14, 20);
    
    // Add Scan Details
    doc.setFontSize(12);
    doc.setTextColor(50, 50, 50);
    doc.text(`Target: ${scan.target}`, 14, 30);
    doc.text(`Platform: ${scan.platform}`, 14, 36);
    doc.text(`Total Issues: ${scan.vulnerabilities?.length || 0}`, 14, 42);
    
    // Add Vulnerabilities Table
    if (scan.vulnerabilities && scan.vulnerabilities.length > 0) {
      const tableColumn = ["Severity", "Title", "Description", "Solution"];
      const tableRows = [];
      
      scan.vulnerabilities.forEach(v => {
        const rowData = [
          v.severity,
          v.title,
          v.description,
          v.solution
        ];
        tableRows.push(rowData);
      });
      
      autoTable(doc, {
        startY: 50,
        head: [tableColumn],
        body: tableRows,
        theme: 'striped',
        styles: { fontSize: 10, cellPadding: 3 },
        headStyles: { fillColor: [41, 128, 185] },
        columnStyles: {
          0: { cellWidth: 20 },
          1: { cellWidth: 40 },
          2: { cellWidth: 65 },
          3: { cellWidth: 65 }
        }
      });
    } else {
      doc.setFontSize(14);
      doc.setTextColor(46, 204, 113); // Green color
      doc.text("No vulnerabilities found! Great job.", 14, 60);
    }
    
    const safeName = scan.target.replace(/[^a-zA-Z0-9]/g, '_');
    doc.save(`SecPure_Report_${safeName}.pdf`);
  };

  return (
    <div className="animate-fade-in">
      <h1>Reports</h1>
      <p className="page-description">Downloadable assessment summaries.</p>
      
      <div style={{display: 'flex', flexDirection: 'column', gap: '16px'}}>
        {scans.length === 0 ? (
          <div className="glass-panel" style={{textAlign: 'center', color: 'var(--text-muted)'}}>
            No completed reports available yet.
          </div>
        ) : (
          scans.slice().reverse().map(scan => (
            <div key={scan.id} className="glass-panel" style={{display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '20px'}}>
              <div style={{display: 'flex', alignItems: 'center', gap: '16px'}}>
                <FileText size={32} color="var(--primary)" />
                <div>
                  <div style={{fontWeight: '600', color: 'white', fontSize: '18px'}}>{scan.target}</div>
                  <div style={{fontSize: '14px', color: 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: '8px', marginTop: '4px'}}>
                     <span style={{textTransform: 'capitalize'}}>{scan.platform}</span> • 
                     <Calendar size={14}/> Report Generated
                  </div>
                </div>
              </div>
              <div style={{display: 'flex', gap: '12px', alignItems: 'center'}}>
                <div style={{textAlign: 'right', marginRight: '16px'}}>
                  <div style={{fontSize: '12px', color: 'var(--text-muted)'}}>Findings</div>
                  <div style={{fontWeight: '600', color: scan.vulnerabilities?.length > 0 ? 'var(--danger)' : 'var(--accent)'}}>{scan.vulnerabilities?.length || 0} Issues</div>
                </div>
                <button onClick={() => handleExport(scan)} className="glass-button secondary" style={{padding: '8px 12px', fontSize: '14px'}}>
                  <Download size={16} /> Export
                </button>
                <button onClick={() => handleDelete(scan.id)} className="glass-button secondary" style={{padding: '8px 12px', color: 'var(--danger)'}}>
                  <Trash2 size={16} />
                </button>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

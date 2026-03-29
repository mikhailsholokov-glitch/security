import { useState } from 'react';
import Dashboard from './pages/Dashboard';
import NewScan from './pages/NewScan';
import Vulnerabilities from './pages/Vulnerabilities';
import Reports from './pages/Reports';
import ScanDetails from './pages/ScanDetails';
import { Shield, LayoutDashboard, PlusCircle, AlertTriangle, FileText } from 'lucide-react';

function App() {
  const [currentPage, setCurrentPage] = useState('dashboard');
  const [selectedScan, setSelectedScan] = useState(null);

  const navigateToScan = (scanId) => {
    setSelectedScan(scanId);
    setCurrentPage('scan-details');
  };

  const renderPage = () => {
    switch(currentPage) {
      case 'dashboard': return <Dashboard onScanClick={navigateToScan} />;
      case 'new-scan': return <NewScan onSuccess={(id) => navigateToScan(id)} />;
      case 'vulnerabilities': return <Vulnerabilities />;
      case 'reports': return <Reports />;
      case 'scan-details': return <ScanDetails scanId={selectedScan} onBack={() => setCurrentPage('dashboard')} />;
      default: return <Dashboard onScanClick={navigateToScan} />;
    }
  };

  return (
    <div className="app-container">
      <aside className="sidebar">
        <div className="logo-container">
          <Shield size={32} className="logo-icon" />
          <span>SecPure</span>
        </div>
        
        <nav className="nav-links">
          <a 
            className={`nav-item ${currentPage === 'dashboard' ? 'active' : ''}`}
            onClick={() => setCurrentPage('dashboard')}
          >
            <LayoutDashboard size={20} />
            Dashboard
          </a>
          <a 
            className={`nav-item ${currentPage === 'new-scan' ? 'active' : ''}`}
            onClick={() => setCurrentPage('new-scan')}
          >
            <PlusCircle size={20} />
            New Scan
          </a>
          <a 
            className={`nav-item ${currentPage === 'vulnerabilities' || currentPage === 'scan-details' ? 'active' : ''}`}
            onClick={() => setCurrentPage('vulnerabilities')}
          >
            <AlertTriangle size={20} />
            Vulnerabilities
          </a>
          <a 
            className={`nav-item ${currentPage === 'reports' ? 'active' : ''}`}
            onClick={() => setCurrentPage('reports')}
          >
            <FileText size={20} />
            Reports
          </a>
        </nav>
      </aside>

      <main className="main-content">
        {renderPage()}
      </main>
    </div>
  );
}

export default App;

import { useState, useRef, useCallback } from 'react';
import { Globe, Smartphone, Play, Loader, Terminal, Upload, FileX, CheckCircle } from 'lucide-react';

export default function NewScan({ onSuccess }) {
  const [platform, setPlatform] = useState('web');
  const [target, setTarget] = useState('');
  const [apkFile, setApkFile] = useState(null);
  const [dragging, setDragging] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const fileInputRef = useRef(null);

  const handleDrop = useCallback((e) => {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer.files[0];
    if (file && file.name.toLowerCase().endsWith('.apk')) {
      setApkFile(file);
      setError('');
    } else {
      setError('Lütfen geçerli bir .apk dosyası seçin.');
    }
  }, []);

  const handleFileChange = (e) => {
    const file = e.target.files[0];
    if (file && file.name.toLowerCase().endsWith('.apk')) {
      setApkFile(file);
      setError('');
    } else {
      setError('Lütfen geçerli bir .apk dosyası seçin.');
    }
  };

  const formatBytes = (bytes) => {
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
    return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
  };

  const handleStartScan = async (e) => {
    e.preventDefault();
    setError('');

    // Android: file upload flow
    if (platform === 'android') {
      if (!apkFile) { setError('Lütfen bir APK dosyası seçin.'); return; }
      setLoading(true);
      try {
        const formData = new FormData();
        formData.append('file', apkFile);
        const res = await fetch('http://localhost:8000/api/scans/upload-apk', {
          method: 'POST',
          body: formData,
        });
        const data = await res.json();
        if (data.scan_id) {
          setTimeout(() => onSuccess(data.scan_id), 800);
        } else {
          setError(data.detail || 'Yükleme başarısız oldu.');
          setLoading(false);
        }
      } catch (err) {
        setError('Sunucuya bağlanılamadı.');
        setLoading(false);
      }
      return;
    }

    // All other platforms: JSON flow
    if (!target) return;
    setLoading(true);
    try {
      const res = await fetch('http://localhost:8000/api/scans/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target, platform }),
      });
      const data = await res.json();
      if (data.scan_id) {
        setTimeout(() => onSuccess(data.scan_id), 800);
      }
    } catch (err) {
      console.error(err);
      setLoading(false);
    }
  };

  const isSubmitDisabled = loading || (platform === 'android' ? !apkFile : !target);

  return (
    <div className="animate-fade-in">
      <style>{`
        @keyframes spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
        .spin { animation: spin 1s linear infinite; }
        .drop-zone {
          border: 2px dashed var(--border-glass);
          border-radius: 12px;
          padding: 36px 24px;
          text-align: center;
          cursor: pointer;
          transition: all 0.2s ease;
          background: transparent;
        }
        .drop-zone:hover, .drop-zone.dragging {
          border-color: var(--primary);
          background: rgba(99,102,241,0.07);
        }
        .drop-zone.has-file {
          border-color: #22c55e;
          background: rgba(34,197,94,0.06);
        }
        .drop-zone.error-zone { border-color: #ef4444; }
      `}</style>

      <h1>Start New Scan</h1>
      <p className="page-description">Configure and launch a new security assessment.</p>

      <div className="glass-panel" style={{ maxWidth: '600px' }}>
        <form onSubmit={handleStartScan} style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>

          {/* Platform selector */}
          <div>
            <label style={{ display: 'block', marginBottom: '12px', color: 'var(--text-muted)', fontWeight: '500' }}>
              Select Platform
            </label>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '16px' }}>
              {[
                { id: 'web',         Icon: Globe,       label: 'Web App' },
                { id: 'android',     Icon: Smartphone,  label: 'Android APK' },
                { id: 'ios',         Icon: Smartphone,  label: 'iOS' },
                { id: 'source_code', Icon: Terminal,    label: 'Source Code' },
              ].map(({ id, Icon, label }) => (
                <div
                  key={id}
                  className="glass-panel"
                  style={{
                    cursor: 'pointer', textAlign: 'center', padding: '16px',
                    border: platform === id ? '2px solid var(--primary)' : '1px solid var(--border-glass)',
                    background: platform === id ? 'var(--bg-glass)' : 'transparent',
                    transition: 'all 0.2s ease',
                  }}
                  onClick={() => { setPlatform(id); setError(''); }}
                >
                  <Icon size={32} color={platform === id ? 'var(--primary)' : 'var(--text-muted)'} style={{ margin: '0 auto 8px' }} />
                  <div style={{ fontWeight: '600', color: platform === id ? 'white' : 'var(--text-muted)', fontSize: '13px' }}>{label}</div>
                </div>
              ))}
            </div>
          </div>

          {/* Input area */}
          {platform === 'android' ? (
            <div>
              <label style={{ display: 'block', marginBottom: '8px', color: 'var(--text-muted)', fontWeight: '500' }}>
                APK Dosyası Yükle
              </label>

              {/* Drop zone */}
              <div
                className={`drop-zone${dragging ? ' dragging' : ''}${apkFile ? ' has-file' : ''}${error ? ' error-zone' : ''}`}
                onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
                onDragLeave={() => setDragging(false)}
                onDrop={handleDrop}
                onClick={() => fileInputRef.current?.click()}
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".apk"
                  style={{ display: 'none' }}
                  onChange={handleFileChange}
                />

                {apkFile ? (
                  <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '10px' }}>
                    <CheckCircle size={40} color="#22c55e" />
                    <div style={{ fontWeight: '600', color: 'white', wordBreak: 'break-all' }}>{apkFile.name}</div>
                    <div style={{ color: 'var(--text-muted)', fontSize: '13px' }}>{formatBytes(apkFile.size)}</div>
                    <button
                      type="button"
                      onClick={(ev) => { ev.stopPropagation(); setApkFile(null); setError(''); if (fileInputRef.current) fileInputRef.current.value = ''; }}
                      style={{ marginTop: '4px', background: 'rgba(239,68,68,0.15)', border: '1px solid rgba(239,68,68,0.4)', color: '#ef4444', borderRadius: '8px', padding: '6px 14px', cursor: 'pointer', fontSize: '13px', display: 'flex', alignItems: 'center', gap: '6px' }}
                    >
                      <FileX size={14} /> Dosyayı Kaldır
                    </button>
                  </div>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '10px' }}>
                    <Upload size={40} color={dragging ? 'var(--primary)' : 'var(--text-muted)'} />
                    <div style={{ fontWeight: '600', color: dragging ? 'white' : 'var(--text-muted)' }}>
                      APK dosyasını buraya sürükleyin
                    </div>
                    <div style={{ color: 'var(--text-muted)', fontSize: '13px' }}>veya tıklayarak seçin</div>
                    <div style={{ marginTop: '4px', background: 'rgba(99,102,241,0.15)', border: '1px solid rgba(99,102,241,0.35)', color: 'var(--primary)', borderRadius: '8px', padding: '6px 18px', fontSize: '13px', fontWeight: '500' }}>
                      Dosya Seç
                    </div>
                  </div>
                )}
              </div>

              {error && (
                <div style={{ marginTop: '8px', color: '#ef4444', fontSize: '13px', display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <FileX size={14} /> {error}
                </div>
              )}
            </div>
          ) : (
            <div>
              <label style={{ display: 'block', marginBottom: '8px', color: 'var(--text-muted)', fontWeight: '500' }}>
                {platform === 'web' ? 'Target URL' : platform === 'source_code' ? 'Git Repository URL' : 'Target'}
              </label>
              <input
                type="text"
                className="glass-input"
                placeholder={
                  platform === 'web' ? 'https://example.com' :
                  platform === 'source_code' ? 'https://github.com/user/repo.git' :
                  'Target'
                }
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                required
                autoFocus
              />
            </div>
          )}

          <button
            type="submit"
            className="glass-button"
            disabled={isSubmitDisabled}
            style={{ marginTop: '8px', width: '100%', fontSize: '16px', padding: '14px' }}
          >
            {loading ? <Loader size={20} className="spin" /> : <Play size={20} />}
            {loading ? 'Starting Scan...' : 'Launch Security Scan'}
          </button>
        </form>
      </div>
    </div>
  );
}

import React, { useState } from 'react';
import './App.css';

function App() {
  const [urlsInput, setUrlsInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [results, setResults] = useState([]);
  const [error, setError] = useState(null);

  const handleAnalyze = async (e) => {
    if (e) e.preventDefault();
    const urls = urlsInput.split('\n').map(u => u.trim()).filter(u => u);
    if (urls.length === 0) return;

    setLoading(true);
    setError(null);
    setResults([]);

    try {
      const response = await fetch('http://localhost:8000/analyze', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ urls }),
      });

      if (!response.ok) {
        const errData = await response.json();
        throw new Error(errData.detail || 'Analysis failed');
      }

      const data = await response.json();
      setResults(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const getVerdictClass = (verdict) => {
    if (verdict.includes('MALICIOUS')) return 'verdict-MALICIOUS';
    if (verdict.includes('SUSPICIOUS')) return 'verdict-SUSPICIOUS';
    if (verdict === 'ERROR') return 'verdict-MALICIOUS';
    return 'verdict-CLEAN';
  };

  const extractVerdictType = (verdict) => {
    if (verdict.includes('MALICIOUS')) return 'MALICIOUS';
    if (verdict.includes('SUSPICIOUS')) return 'SUSPICIOUS';
    if (verdict === 'ERROR') return 'ERROR';
    return 'CLEAN';
  };

  return (
    <div className="app-container">
      <header className="header">
        <h1>🛡️ Phish-Triage</h1>
        <p>Bulk AI-Powered SOC URL Analysis Dashboard</p>
      </header>

      <main className="analysis-card" style={{ maxWidth: '900px' }}>
        <form onSubmit={handleAnalyze} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <textarea
            className="url-input"
            placeholder="Enter URLs (one per line, max 10)..."
            value={urlsInput}
            onChange={(e) => setUrlsInput(e.target.value)}
            disabled={loading}
          />
          <button type="submit" className="analyze-btn" disabled={loading || !urlsInput.trim()}>
            {loading ? <div className="loading-spinner" /> : 'Analyze URLs'}
          </button>
        </form>

        {error && (
          <div style={{ color: 'var(--accent-danger)', marginTop: '1rem', textAlign: 'center' }}>
            Error: {error}
          </div>
        )}
      </main>

      {results.length > 0 && (
        <div className="results-list">
          {results.map((result, index) => (
            <div key={index} className="result-item">
              <div className="verdict-header">
                <div style={{ flex: 1, minWidth: 0 }}>
                  <h3 style={{ color: 'var(--text-secondary)', fontSize: '0.8rem', textTransform: 'uppercase' }}>URL Analysis</h3>
                  <div style={{ fontSize: '1.2rem', fontWeight: 'bold', marginTop: '0.5rem', wordBreak: 'break-all' }}>
                    {result.url}
                  </div>
                </div>
                <div className={`verdict-badge ${getVerdictClass(result.verdict)}`}>
                  {extractVerdictType(result.verdict)}
                </div>
              </div>

              {result.stats ? (
                <div className="stats-grid" style={{ margin: '1.5rem 0' }}>
                  <div className="stat-item">
                    <span className="stat-value" style={{ color: 'var(--accent-danger)' }}>{result.stats.malicious}</span>
                    <span className="stat-label">Malicious</span>
                  </div>
                  <div className="stat-item">
                    <span className="stat-value" style={{ color: 'var(--accent-warning)' }}>{result.stats.suspicious}</span>
                    <span className="stat-label">Suspicious</span>
                  </div>
                  <div className="stat-item">
                    <span className="stat-value" style={{ color: 'var(--accent-success)' }}>{result.stats.harmless}</span>
                    <span className="stat-label">Harmless</span>
                  </div>
                  <div className="stat-item">
                    <span className="stat-value" style={{ color: 'var(--text-secondary)' }}>{result.stats.undetected}</span>
                    <span className="stat-label">Undetected</span>
                  </div>
                </div>
              ) : (
                <div style={{ color: 'var(--accent-danger)', margin: '1rem 0' }}>
                  {result.error || "Limited availability of data."}
                </div>
              )}

              <div className="ai-report">
                <h4 style={{ marginBottom: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  🤖 AI Intelligence Report
                </h4>
                <div style={{ whiteSpace: 'pre-wrap', color: 'var(--text-primary)' }}>
                  {result.verdict}
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      <footer style={{ marginTop: '2rem', color: 'var(--text-secondary)', fontSize: '0.8rem', textAlign: 'center' }}>
        Securely powered by VirusTotal and Groq (Llama-3.3-70b)
      </footer>
    </div>
  );
}

export default App;

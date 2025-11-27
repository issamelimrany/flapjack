import { useState } from 'react';
import { Shield, AlertTriangle, CheckCircle, Search, Globe, Lock, Code, FileText, Server } from 'lucide-react';
import { analyzeUrl } from './services/api';
import './App.css';

function App() {
  const [url, setUrl] = useState('');
  const [scanContent, setScanContent] = useState(false);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  const handleAnalyze = async (e) => {
    e.preventDefault();
    if (!url) return;

    setLoading(true);
    setError(null);
    setResult(null);

    try {
      const data = await analyzeUrl(url, scanContent);
      setResult(data);
    } catch (err) {
      setError('Failed to analyze URL. Please check the backend connection.');
    } finally {
      setLoading(false);
    }
  };

  const getVerdictColor = (verdict) => {
    switch (verdict) {
      case 'Safe': return 'verdict-safe';
      case 'Suspicious': return 'verdict-suspicious';
      case 'Malicious': return 'verdict-malicious';
      default: return '';
    }
  };

  const getScoreColor = (score) => {
    if (score >= 60) return '#ef4444';
    if (score >= 30) return '#f59e0b';
    return '#10b981';
  };

  return (
    <div className="container">
      <header style={{ textAlign: 'center', marginBottom: '3rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '1rem', marginBottom: '1rem' }}>
          <Shield size={48} color="#3b82f6" />
          <h1 style={{ fontSize: '2.5rem', margin: 0, background: 'linear-gradient(to right, #3b82f6, #8b5cf6)', WebkitBackgroundClip: 'text', WebkitTextFillColor: 'transparent' }}>
            URL Intelligence
          </h1>
        </div>
        <p style={{ color: 'var(--text-secondary)', fontSize: '1.1rem' }}>
          Advanced cybersecurity triage and threat detection
        </p>
      </header>

      <div className="glass-card">
        <form onSubmit={handleAnalyze}>
          <div className="input-group">
            <input
              type="text"
              placeholder="Enter URL to analyze (e.g., http://example.com)"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
            />
            <button type="submit" disabled={loading}>
              {loading ? 'Analyzing...' : 'Analyze URL'}
            </button>
          </div>
          <div className="checkbox-wrapper">
            <input
              type="checkbox"
              id="scanContent"
              checked={scanContent}
              onChange={(e) => setScanContent(e.target.checked)}
            />
            <label htmlFor="scanContent">Enable Deep Content Analysis (Scraping)</label>
          </div>
        </form>
      </div>

      {error && (
        <div className="glass-card" style={{ marginTop: '2rem', borderColor: 'var(--danger)', color: 'var(--danger)' }}>
          <AlertTriangle size={24} style={{ marginRight: '0.5rem', verticalAlign: 'middle' }} />
          {error}
        </div>
      )}

      {result && (
        <div className="grid">
          {/* Verdict Card */}
          <div className="glass-card" style={{ gridColumn: '1 / -1', textAlign: 'center' }}>
            <h2 style={{ color: 'var(--text-secondary)', fontSize: '0.875rem', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
              Analysis Verdict
            </h2>
            <div className={`verdict-badge ${getVerdictColor(result.verdict)}`} style={{ fontSize: '1.5rem', padding: '0.75rem 2rem', marginTop: '1rem' }}>
              {result.verdict}
            </div>
            <div className="score-gauge" style={{ color: getScoreColor(result.risk_score) }}>
              {result.risk_score.toFixed(0)}/100
            </div>
            <p style={{ color: 'var(--text-secondary)' }}>Risk Score</p>
          </div>

          {/* URL Structure */}
          <div className="glass-card">
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '1rem' }}>
              <Globe size={20} color="var(--accent-primary)" />
              <h3 style={{ margin: 0 }}>URL Structure</h3>
            </div>
            <ul className="feature-list">
              <li className="feature-item">
                <span className="label">Domain</span>
                <span className="value">{result.features.domain}</span>
              </li>
              <li className="feature-item">
                <span className="label">Subdomain</span>
                <span className="value">{result.features.subdomain || '-'}</span>
              </li>
              <li className="feature-item">
                <span className="label">TLD</span>
                <span className="value">{result.features.suffix}</span>
              </li>
              <li className="feature-item">
                <span className="label">Entropy</span>
                <span className="value">{result.features.entropy.toFixed(2)}</span>
              </li>
            </ul>
          </div>

          {/* Security Indicators */}
          <div className="glass-card">
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '1rem' }}>
              <Lock size={20} color="var(--accent-secondary)" />
              <h3 style={{ margin: 0 }}>Security Indicators</h3>
            </div>
            <ul className="feature-list">
              <li className="feature-item">
                <span className="label">Is IP Address</span>
                <span className="value" style={{ color: result.features.is_ip_address ? 'var(--danger)' : 'var(--success)' }}>
                  {result.features.is_ip_address ? 'Yes' : 'No'}
                </span>
              </li>
              <li className="feature-item">
                <span className="label">Suspicious Keywords</span>
                <span className="value" style={{ color: result.features.has_suspicious_keywords ? 'var(--warning)' : 'var(--success)' }}>
                  {result.features.has_suspicious_keywords ? result.features.suspicious_keywords.join(', ') : 'None'}
                </span>
              </li>
              <li className="feature-item">
                <span className="label">Length</span>
                <span className="value">{result.features.length} chars</span>
              </li>
            </ul>
          </div>

          {/* Content Analysis */}
          {result.content_features && (
            <div className="glass-card" style={{ gridColumn: '1 / -1' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '1rem' }}>
                <FileText size={20} color="#10b981" />
                <h3 style={{ margin: 0 }}>Content Analysis</h3>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(250px, 1fr))', gap: '1rem' }}>
                <div>
                  <h4 style={{ color: 'var(--text-secondary)', marginBottom: '0.5rem' }}>Page Title</h4>
                  <p style={{ background: 'rgba(0,0,0,0.2)', padding: '0.5rem', borderRadius: '0.25rem' }}>
                    {result.content_features.title || 'No Title'}
                  </p>
                </div>
                <div>
                  <h4 style={{ color: 'var(--text-secondary)', marginBottom: '0.5rem' }}>Login Form Detected</h4>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', color: result.content_features.has_login_form ? 'var(--danger)' : 'var(--text-primary)' }}>
                    {result.content_features.has_login_form ? <AlertTriangle size={16} /> : <CheckCircle size={16} />}
                    {result.content_features.has_login_form ? 'Yes' : 'No'}
                  </div>
                </div>
                <div>
                  <h4 style={{ color: 'var(--text-secondary)', marginBottom: '0.5rem' }}>External Form Actions</h4>
                  {result.content_features.external_form_actions.length > 0 ? (
                    <ul style={{ margin: 0, paddingLeft: '1rem', color: 'var(--warning)' }}>
                      {result.content_features.external_form_actions.map((action, i) => (
                        <li key={i} style={{ wordBreak: 'break-all' }}>{action}</li>
                      ))}
                    </ul>
                  ) : (
                    <span style={{ color: 'var(--text-secondary)' }}>None</span>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default App;

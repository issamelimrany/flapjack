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
      <header>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '12px', marginBottom: '16px' }}>
          <Shield size={40} color="#fff" />
          <h1>URL Intelligence</h1>
        </div>
        <div className="subtitle">
          Advanced cybersecurity triage and threat detection
        </div>
      </header>

      <div className="card">
        <form onSubmit={handleAnalyze}>
          <div className="input-group">
            <input
              type="text"
              placeholder="Enter URL to analyze..."
              value={url}
              onChange={(e) => setUrl(e.target.value)}
            />
            <button type="submit" disabled={loading}>
              {loading ? 'Analyzing...' : 'Analyze'}
            </button>
          </div>
          <div className="checkbox-wrapper">
            <input
              type="checkbox"
              id="scanContent"
              checked={scanContent}
              onChange={(e) => setScanContent(e.target.checked)}
            />
            <label htmlFor="scanContent">Enable Deep Content Analysis</label>
          </div>
        </form>
      </div>

      {error && (
        <div className="card" style={{ marginTop: '24px', borderColor: 'var(--danger)', color: 'var(--danger)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <AlertTriangle size={20} />
            {error}
          </div>
        </div>
      )}

      {result && (
        <div className="grid">
          {/* Verdict Card */}
          <div className="card" style={{ gridColumn: '1 / -1', textAlign: 'center' }}>
            <div className="score-display">
              <div className={`verdict-badge ${getVerdictColor(result.verdict)}`}>
                {result.verdict}
              </div>
              <div className="score-value" style={{ color: getScoreColor(result.risk_score), marginTop: '24px' }}>
                {result.risk_score.toFixed(0)}
              </div>
              <div className="score-label">Risk Score</div>
            </div>
          </div>

          {/* URL Structure */}
          <div className="card">
            <div className="section-title">
              <Globe size={18} />
              <span>URL Structure</span>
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
          <div className="card">
            <div className="section-title">
              <Lock size={18} />
              <span>Security Indicators</span>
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
            <div className="card" style={{ gridColumn: '1 / -1' }}>
              <div className="section-title">
                <FileText size={18} />
                <span>Content Analysis</span>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(250px, 1fr))', gap: '24px' }}>
                <div>
                  <div className="label" style={{ marginBottom: '8px' }}>Page Title</div>
                  <div style={{ background: '#222', padding: '12px', borderRadius: '6px', fontSize: '0.9rem' }}>
                    {result.content_features.title || 'No Title'}
                  </div>
                </div>
                <div>
                  <div className="label" style={{ marginBottom: '8px' }}>Login Form Detected</div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: result.content_features.has_login_form ? 'var(--danger)' : 'var(--text-primary)' }}>
                    {result.content_features.has_login_form ? <AlertTriangle size={16} /> : <CheckCircle size={16} />}
                    {result.content_features.has_login_form ? 'Yes' : 'No'}
                  </div>
                </div>
                <div>
                  <div className="label" style={{ marginBottom: '8px' }}>External Form Actions</div>
                  {result.content_features.external_form_actions.length > 0 ? (
                    <ul style={{ margin: 0, paddingLeft: '1rem', color: 'var(--warning)', fontSize: '0.9rem' }}>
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

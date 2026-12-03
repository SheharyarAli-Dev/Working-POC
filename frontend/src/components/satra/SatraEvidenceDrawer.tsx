import React from 'react';
import { X, FileCode, Shield, Terminal, AlertTriangle, CheckCircle2 } from 'lucide-react';

interface SatraEvidenceDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  evidenceData: any;
  proofData: any;
}

const NOT_RECORDED = 'Not recorded';

const pill = (verified: boolean | null) => {
  if (verified === true) return { label: 'RUNTIME VERIFIED', color: '#15803d', bg: '#f0fdf4' };
  if (verified === false) return { label: 'RUNTIME NOT VERIFIED · DOWNGRADED', color: '#b45309', bg: '#fffbeb' };
  return { label: 'RUNTIME EVIDENCE NOT RECORDED', color: '#64748b', bg: '#f1f5f9' };
};

export const SatraEvidenceDrawer: React.FC<SatraEvidenceDrawerProps> = ({
  isOpen,
  onClose,
  evidenceData,
  proofData
}) => {
  if (!isOpen) return null;

  const verified = proofData?.runtime_evidence_verified === true || proofData?.assurance === 'VERIFIED';
  const status = verified === true ? 'verified' : verified === false ? 'downgraded' : 'unrecorded';
  const runtime = pill(proofData?.runtime_evidence_verified ?? null);
  const source = proofData?.simulated === true ? 'SIMULATED EVIDENCE (scenario fixture)' : proofData?.simulated === false ? 'EXECUTED RUN (backend reported)' : 'Evidence source not recorded';

  const ids = proofData?.container_ids && typeof proofData.container_ids === 'object' ? proofData.container_ids : {};
  const showIds = verified === true;

  return (
    <>
      <div className="satra-drawer-backdrop" onClick={onClose} />
      <div className="satra-drawer-panel">
        <div className="satra-drawer-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <FileCode size={16} color="var(--accent-emerald)" />
            <div>
              <div style={{ fontSize: '13px', fontWeight: 700, color: 'var(--ink-primary)' }}>
                Assurance Evidence &amp; Proof Drawer
              </div>
              <div style={{ fontSize: '11px', color: 'var(--ink-muted)', display: 'flex', alignItems: 'center', gap: '6px' }}>
                <span style={{ fontSize: '9px', fontWeight: 800, border: '1px solid', padding: '1px 6px', borderRadius: '3px', background: runtime.bg, color: runtime.color }}>{runtime.label}</span>
                <span style={{ fontSize: '10px', color: 'var(--ink-muted)' }}>{source}</span>
              </div>
            </div>
          </div>
          <button
            onClick={onClose}
            style={{
              padding: '6px',
              borderRadius: '4px',
              border: '1px solid var(--border-light)',
              background: '#ffffff',
              cursor: 'pointer',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: 'var(--ink-secondary)'
            }}
          >
            <X size={15} />
          </button>
        </div>

        <div className="satra-drawer-body">
          {proofData && (
            <>
              <div style={{ marginBottom: '12px' }}>
                <div style={{ fontSize: '10.5px', fontWeight: 700, color: 'var(--ink-muted)', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: '6px', display: 'flex', alignItems: 'center', gap: '4px' }}>
                  <Terminal size={12} color="#0284c7" />
                  <span>Sandbox Command / Configuration Reported by Backend</span>
                </div>
                <pre style={{
                  background: '#0f172a',
                  color: '#38bdf8',
                  padding: '12px',
                  borderRadius: 'var(--radius-sm)',
                  fontFamily: 'monospace',
                  fontSize: '11px',
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-all',
                  border: '1px solid #1e293b'
                }}>
                  {proofData.docker_command || NOT_RECORDED}
                </pre>
              </div>

              <div style={{ marginBottom: '12px', background: runtime.bg, border: `1px solid ${status === 'verified' ? '#bbf7d0' : status === 'downgraded' ? '#fde68a' : '#e2e8f0'}`, borderRadius: 'var(--radius-sm)', padding: '10px 12px' }}>
                <div style={{ fontSize: '10.5px', fontWeight: 700, color: runtime.color, textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: '6px', display: 'flex', alignItems: 'center', gap: '4px' }}>
                  {status === 'verified' ? <CheckCircle2 size={12} color={runtime.color} /> : status === 'downgraded' ? <AlertTriangle size={12} color={runtime.color} /> : <Shield size={12} color={runtime.color} />}
                  <span>Container &amp; Image Identity</span>
                </div>
                <div style={{
                  background: '#f8fafc',
                  border: '1px solid var(--border-light)',
                  borderRadius: 'var(--radius-sm)',
                  padding: '10px 12px',
                  fontFamily: 'monospace',
                  fontSize: '10.5px',
                  color: 'var(--ink-primary)',
                  wordBreak: 'break-all',
                  marginTop: 4
                }}>
                  <div>Baseline Container: <strong>{showIds ? (ids.baseline || NOT_RECORDED) : 'Withheld — runtime not verified'}</strong></div>
                  <div>Candidate Container: <strong>{showIds ? (ids.candidate || NOT_RECORDED) : 'Withheld — runtime not verified'}</strong></div>
                  <div>Image Digest: <strong>{showIds ? (proofData.image_digest || NOT_RECORDED) : 'Withheld — runtime not verified'}</strong></div>
                </div>
              </div>
            </>
          )}

          <div style={{ flex: 1, display: 'flex', flexDirection: 'column' }}>
            <div style={{ fontSize: '10.5px', fontWeight: 700, color: 'var(--ink-muted)', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: '6px' }}>
              Full Evidence &amp; Gate Trace (JSON)
            </div>
            <pre style={{
              flex: 1,
              background: '#0f172a',
              color: '#cbd5e1',
              padding: '12px',
              borderRadius: 'var(--radius-sm)',
              fontFamily: 'monospace',
              fontSize: '10.5px',
              overflow: 'auto',
              maxHeight: '400px',
              border: '1px solid #1e293b'
            }}>
              {JSON.stringify(evidenceData || proofData?.evidence_json || {}, null, 2)}
            </pre>
          </div>
        </div>

        <div className="satra-drawer-footer">
          <button
            onClick={onClose}
            className="btn-secondary"
            style={{ padding: '8px 16px', fontSize: '12px' }}
          >
            Close Drawer
          </button>
        </div>
      </div>
    </>
  );
};

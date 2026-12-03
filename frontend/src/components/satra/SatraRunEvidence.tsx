import React from 'react';
import { ShieldCheck, AlertTriangle, GitBranch, FlaskConical, Container } from 'lucide-react';
import {
  baselineExpectationView,
  executionSummary,
  primaryContractView,
  runtimeEvidenceView,
  testSelectionView,
} from '../satraEvidencePresentation';

interface SatraRunEvidenceProps {
  evidence: any;
  proof: any;
  sourceLabel: string;
}

const cardStyle: React.CSSProperties = {
  border: '1px solid var(--border-light)',
  borderRadius: 'var(--radius-sm)',
  padding: '12px 14px',
  background: '#ffffff',
};

const labelStyle: React.CSSProperties = {
  fontSize: '9.5px',
  fontWeight: 800,
  letterSpacing: '0.08em',
  color: 'var(--ink-muted)',
  textTransform: 'uppercase',
  marginBottom: '6px',
};

const valueStyle: React.CSSProperties = {
  fontSize: '12px',
  color: 'var(--ink-primary)',
  lineHeight: 1.5,
  overflowWrap: 'anywhere',
};

export const SatraRunEvidence: React.FC<SatraRunEvidenceProps> = ({ evidence, proof, sourceLabel }) => {
  if (!evidence) return null;

  const contract = primaryContractView(evidence);
  const selection = testSelectionView(evidence);
  const runtime = runtimeEvidenceView(evidence, proof);
  const baseline = baselineExpectationView(evidence);

  const selectionTone = selection.fallback
    ? { color: '#b45309', text: 'FAIL-SAFE FULL-SUITE FALLBACK' }
    : selection.optimized
      ? { color: '#15803d', text: 'TARGETED SELECTION · TESTS PRUNED' }
      : { color: '#475569', text: 'FULL AVAILABLE SET · NO PRUNING CLAIMED' };

  const runtimeTone = runtime.verified === true
    ? { background: '#f0fdf4', border: '#bbf7d0', color: '#15803d' }
    : runtime.verified === false
      ? { background: '#fffbeb', border: '#fde68a', color: '#b45309' }
      : { background: '#f8fafc', border: '#e2e8f0', color: '#475569' };

  return (
    <div className="satra-run-evidence" aria-label="SATRA run evidence summary">
      <div className="satra-run-evidence-head">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <ShieldCheck size={15} color="#0284c7" />
          <strong style={{ fontSize: '12.5px', color: 'var(--ink-primary)' }}>Run evidence at a glance</strong>
        </div>
        <span className="badge" style={{ background: '#f1f5f9', color: '#475569', fontSize: '9.5px' }}>{sourceLabel}</span>
      </div>

      <div className="satra-run-evidence-grid">
        <div style={cardStyle}>
          <div style={labelStyle}><GitBranch size={11} style={{ marginRight: 4, verticalAlign: '-1px' }} />Primary security contract</div>
          <div style={valueStyle}>
            <strong>{contract.family}</strong> · <code>{contract.ruleId}</code>
          </div>
          <div style={{ ...valueStyle, color: 'var(--ink-secondary)', fontSize: 11, marginTop: 4 }}>
            {contract.file !== 'Not recorded' ? `${contract.file}${contract.route ? ` · ${contract.route}` : ''}` : 'Changed region not recorded'}
          </div>
          <div style={{ ...valueStyle, color: 'var(--ink-secondary)', fontSize: 11, marginTop: 4 }}>{contract.obligation}</div>
        </div>

        <div style={cardStyle}>
          <div style={labelStyle}><FlaskConical size={11} style={{ marginRight: 4, verticalAlign: '-1px' }} />Test selection</div>
          <div style={{ ...valueStyle, fontWeight: 700, color: selectionTone.color, fontSize: 11 }}>{selectionTone.text}</div>
          <div style={{ ...valueStyle, marginTop: 4 }}>
            {selection.available
              ? `${selection.selected.length} selected · ${selection.pruned.length} pruned`
              : 'Selection details not recorded'}
          </div>
          <div style={{ ...valueStyle, color: 'var(--ink-secondary)', fontSize: 11, marginTop: 4 }}>{selection.reason}</div>
        </div>

        <div style={{ ...cardStyle, background: runtimeTone.background, borderColor: runtimeTone.border }}>
          <div style={labelStyle}><Container size={11} style={{ marginRight: 4, verticalAlign: '-1px' }} />Sandbox runtime evidence</div>
          <div style={{ ...valueStyle, fontWeight: 800, color: runtimeTone.color, fontSize: 11 }}>{runtime.label}</div>
          <div style={{ ...valueStyle, fontFamily: 'monospace', fontSize: 10.5, marginTop: 4 }}>
            baseline {runtime.baselineContainer} · candidate {runtime.candidateContainer}
          </div>
          <div style={{ ...valueStyle, fontFamily: 'monospace', fontSize: 10.5, marginTop: 2 }}>image {runtime.imageDigest}</div>
        </div>

        <div style={cardStyle}>
          <div style={labelStyle}><AlertTriangle size={11} style={{ marginRight: 4, verticalAlign: '-1px' }} />Baseline expectation</div>
          <div style={valueStyle}>
            {baseline.expected
              ? `Expected baseline violation · ${baseline.family}`
              : 'No expected baseline violation recorded'}
          </div>
          <div style={{ ...valueStyle, color: 'var(--ink-secondary)', fontSize: 11, marginTop: 4 }}>
            {baseline.gatePassed === true ? 'Gate 5 passed' : baseline.gatePassed === false ? 'Gate 5 failed' : 'Gate 5 state not recorded'}
            {baseline.detail ? ` — ${baseline.detail}` : ''}
          </div>
        </div>
      </div>

      <div className="satra-run-evidence-exec">
        <span><strong>Baseline</strong> {executionSummary(evidence, 'baseline')}</span>
        <span><strong>Candidate</strong> {executionSummary(evidence, 'candidate')}</span>
        <span><strong>Repeat</strong> {executionSummary(evidence, 'repeat')}</span>
      </div>
    </div>
  );
};

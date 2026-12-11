import test from 'node:test';
import assert from 'node:assert/strict';
import { SAMPLE_SCAN_PRESETS, analyzeDefensiveSource } from './vulnScanner';

test('analyzeDefensiveSource detects critical AI pickle, command injection, K8s privileged, and SQLi flaws', () => {
  const aiReport = analyzeDefensiveSource(SAMPLE_SCAN_PRESETS[0].code);
  assert.ok(aiReport.findings.some((f) => f.cwe === 'CWE-502'));
  assert.ok(aiReport.findings.some((f) => f.cwe === 'CWE-78'));
  assert.ok(aiReport.findings.some((f) => f.cwe === 'CWE-74'));
  assert.ok(aiReport.riskScore >= 75);

  const k8sReport = analyzeDefensiveSource(SAMPLE_SCAN_PRESETS[1].code);
  assert.ok(k8sReport.findings.some((f) => f.cwe === 'CWE-250'));
  assert.ok(k8sReport.findings.some((f) => f.cwe === 'CWE-918'));
});

test('analyzeDefensiveSource passes clean hardened Rust/TS snippets with 0 risk score', () => {
  const clean = analyzeDefensiveSource(`
    const hash = crypto.createHash('sha256').update(payload).digest('hex');
    const row = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  `);
  assert.equal(clean.findings.length, 0);
  assert.equal(clean.riskScore, 0);
});

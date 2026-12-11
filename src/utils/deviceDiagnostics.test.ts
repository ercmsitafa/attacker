import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeHostPostureScore,
  isRestrictedIpAddress,
  validateInspectHostInput,
} from './deviceDiagnostics';

test('isRestrictedIpAddress blocks loopback, RFC1918, metadata, CGNAT, and IPv6 ULA', () => {
  assert.equal(isRestrictedIpAddress('127.0.0.1'), true);
  assert.equal(isRestrictedIpAddress('169.254.169.254'), true);
  assert.equal(isRestrictedIpAddress('10.10.24.15'), true);
  assert.equal(isRestrictedIpAddress('172.16.5.2'), true);
  assert.equal(isRestrictedIpAddress('192.168.1.50'), true);
  assert.equal(isRestrictedIpAddress('100.64.0.1'), true);
  assert.equal(isRestrictedIpAddress('::1'), true);
  assert.equal(isRestrictedIpAddress('::ffff:169.254.169.254'), true);
  assert.equal(isRestrictedIpAddress('fe80::1'), true);

  assert.equal(isRestrictedIpAddress('1.1.1.1'), false);
  assert.equal(isRestrictedIpAddress('8.8.8.8'), false);
  assert.equal(isRestrictedIpAddress('2606:4700:4700::1111'), false);
});

test('validateInspectHostInput allows public FQDNs/IPs and rejects localhost/.internal', () => {
  assert.deepEqual(validateInspectHostInput('https://cloudflare.com/docs'), {
    valid: true,
    hostname: 'cloudflare.com',
    port: 443,
  });
  assert.equal(validateInspectHostInput('localhost').valid, false);
  assert.equal(validateInspectHostInput('metadata.google.internal').valid, false);
  assert.equal(validateInspectHostInput('192.168.0.10').valid, false);
});

test('computeHostPostureScore calculates accurate grade and deductions', () => {
  const strong = computeHostPostureScore({
    tlsProtocol: 'TLSv1.3',
    certDaysRemaining: 90,
    certAuthorized: true,
    headers: {
      strictTransportSecurity: 'max-age=31536000; includeSubDomains',
      contentSecurityPolicy: "default-src 'self'",
      xContentTypeOptions: 'nosniff',
      xFrameOptions: 'DENY',
      referrerPolicy: 'strict-origin',
      permissionsPolicy: 'geolocation=()',
      serverHeader: null,
    },
    hasDmarc: true,
    hasSpf: true,
  });
  assert.equal(strong.score, 100);
  assert.equal(strong.grade, 'A+');

  const weak = computeHostPostureScore({
    tlsProtocol: null,
    certDaysRemaining: 2,
    certAuthorized: false,
    headers: {
      strictTransportSecurity: null,
      contentSecurityPolicy: null,
      xContentTypeOptions: null,
      xFrameOptions: null,
      referrerPolicy: null,
      permissionsPolicy: null,
      serverHeader: 'Apache',
    },
    hasDmarc: false,
    hasSpf: false,
  });
  assert.equal(weak.score, 0);
  assert.equal(weak.grade, 'F');
});

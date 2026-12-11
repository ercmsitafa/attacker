import net from 'node:net';

export interface HostValidationResult {
  valid: boolean;
  hostname?: string;
  port?: number;
  reason?: string;
}

export interface PostureHeaderResult {
  strictTransportSecurity: string | null;
  contentSecurityPolicy: string | null;
  xContentTypeOptions: string | null;
  xFrameOptions: string | null;
  referrerPolicy: string | null;
  permissionsPolicy: string | null;
  serverHeader: string | null;
}

export interface PostureAuditResult {
  score: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  findings: { severity: 'PASS' | 'WARN' | 'HIGH'; control: string; detail: string }[];
}

export function isRestrictedIpAddress(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase();
  if (!ip) return true;

  // Handle IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1 or ::ffff:169.254.169.254
  if (ip.startsWith('::ffff:')) {
    return isRestrictedIpAddress(ip.slice(7));
  }

  const v = net.isIP(ip);
  if (v === 4) {
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
      return true;
    }
    const [a, b] = parts;
    if (a === 0) return true; // 0.0.0.0/8 ("this network")
    if (a === 10) return true; // RFC 1918 10.0.0.0/8
    if (a === 127) return true; // Loopback 127.0.0.0/8
    if (a === 169 && b === 254) return true; // Link-local & cloud metadata 169.254.0.0/16
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC 1918 172.16.0.0/12
    if (a === 192 && b === 168) return true; // RFC 1918 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
    if (a >= 224) return true; // Multicast & reserved
    return false;
  }

  if (v === 6) {
    if (ip === '::' || ip === '::1') return true;
    if (ip.startsWith('fe80:') || ip.startsWith('fe90:') || ip.startsWith('fea0:') || ip.startsWith('feb0:')) {
      return true; // Link-local fe80::/10
    }
    if (ip.startsWith('fc') || ip.startsWith('fd')) {
      return true; // ULA fc00::/7
    }
    if (ip.startsWith('ff')) return true; // Multicast
    return false;
  }

  return true;
}

export function validateInspectHostInput(rawTarget: string): HostValidationResult {
  let target = rawTarget.trim();
  if (!target) {
    return { valid: false, reason: 'Enter a public domain name or public IP address.' };
  }

  // Strip optional scheme and path cleanly
  if (/^https?:\/\//i.test(target)) {
    try {
      const parsed = new URL(target);
      target = parsed.hostname;
    } catch {
      return { valid: false, reason: 'Malformed URL target.' };
    }
  }

  // Extract optional :port only for simple host:port
  let port = 443;
  const colonCount = (target.match(/:/g) || []).length;
  if (colonCount === 1 && !target.startsWith('[')) {
    const [h, pStr] = target.split(':');
    const parsedPort = Number(pStr);
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      return { valid: false, reason: 'Invalid TCP port specified.' };
    }
    target = h;
    port = parsedPort;
  }

  const lower = target.toLowerCase().replace(/\.$/, '');
  if (!lower || lower.length > 253) {
    return { valid: false, reason: 'Hostname length out of bounds.' };
  }

  if (
    lower === 'localhost' ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal') ||
    lower.endsWith('.localhost')
  ) {
    return {
      valid: false,
      reason: 'Loopback and internal .local/.internal names are blocked by server outbound policy; use the Local Companion Agent or WebRTC/QR Device Bridge for local machines.',
    };
  }

  if (net.isIP(lower)) {
    if (isRestrictedIpAddress(lower)) {
      return {
        valid: false,
        reason: 'Private, loopback, and metadata IP ranges cannot be scanned from the cloud relay. Pair your local device via the Hardware & QR Bridge instead.',
      };
    }
    return { valid: true, hostname: lower, port };
  }

  const domainRegex = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
  if (!domainRegex.test(lower)) {
    return { valid: false, reason: 'Enter a valid FQDN (e.g., cloudflare.com) or public IP.' };
  }

  return { valid: true, hostname: lower, port };
}

export function computeHostPostureScore(input: {
  tlsProtocol: string | null;
  certDaysRemaining: number | null;
  certAuthorized: boolean;
  headers: PostureHeaderResult;
  hasDmarc: boolean;
  hasSpf: boolean;
}): PostureAuditResult {
  let score = 100;
  const findings: PostureAuditResult['findings'] = [];

  if (input.tlsProtocol === 'TLSv1.3') {
    findings.push({ severity: 'PASS', control: 'TLS Protocol', detail: 'TLSv1.3 negotiated with forward secrecy.' });
  } else if (input.tlsProtocol === 'TLSv1.2') {
    score -= 10;
    findings.push({ severity: 'WARN', control: 'TLS Protocol', detail: 'TLSv1.2 negotiated; enable TLSv1.3 for modern 0-RTT & cipher hygiene.' });
  } else {
    score -= 35;
    findings.push({ severity: 'HIGH', control: 'TLS Protocol', detail: `Weak or missing TLS negotiation (${input.tlsProtocol || 'none'}).` });
  }

  if (input.certAuthorized && input.certDaysRemaining !== null && input.certDaysRemaining > 14) {
    findings.push({
      severity: 'PASS',
      control: 'X.509 Certificate',
      detail: `Trusted CA chain valid for ${input.certDaysRemaining} days.`,
    });
  } else {
    score -= 25;
    findings.push({
      severity: 'HIGH',
      control: 'X.509 Certificate',
      detail: 'Certificate untrusted, expired, or expiring within 14 days.',
    });
  }

  if (input.headers.strictTransportSecurity) {
    findings.push({ severity: 'PASS', control: 'HSTS', detail: input.headers.strictTransportSecurity });
  } else {
    score -= 12;
    findings.push({ severity: 'WARN', control: 'HSTS', detail: 'Missing Strict-Transport-Security header.' });
  }

  if (input.headers.contentSecurityPolicy) {
    findings.push({ severity: 'PASS', control: 'Content-Security-Policy', detail: 'Active CSP policy enforced.' });
  } else {
    score -= 14;
    findings.push({ severity: 'WARN', control: 'Content-Security-Policy', detail: 'Missing Content-Security-Policy XSS defense header.' });
  }

  if (input.headers.xContentTypeOptions?.toLowerCase() === 'nosniff') {
    findings.push({ severity: 'PASS', control: 'X-Content-Type-Options', detail: 'nosniff active.' });
  } else {
    score -= 6;
    findings.push({ severity: 'WARN', control: 'X-Content-Type-Options', detail: 'Missing nosniff MIME guard.' });
  }

  if (input.hasDmarc && input.hasSpf) {
    findings.push({ severity: 'PASS', control: 'Email Auth (SPF + DMARC)', detail: 'Both SPF and DMARC TXT records published.' });
  } else {
    score -= 8;
    findings.push({
      severity: 'WARN',
      control: 'Email Auth (SPF + DMARC)',
      detail: `SPF: ${input.hasSpf ? 'Present' : 'Missing'} · DMARC: ${input.hasDmarc ? 'Present' : 'Missing'}`,
    });
  }

  const clamped = Math.max(0, Math.min(100, score));
  let grade: PostureAuditResult['grade'] = 'F';
  if (clamped >= 95) grade = 'A+';
  else if (clamped >= 85) grade = 'A';
  else if (clamped >= 75) grade = 'B';
  else if (clamped >= 60) grade = 'C';
  else if (clamped >= 45) grade = 'D';

  return { score: clamped, grade, findings };
}

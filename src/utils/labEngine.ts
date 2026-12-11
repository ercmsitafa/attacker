// Deterministic simulation and validation engines for the 6 interactive cybersecurity labs

export interface PacketRecord {
  id: number;
  timestamp: string;
  srcIp: string;
  dstIp: string;
  srcPort: number;
  dstPort: number;
  protocol: 'TCP' | 'DNS' | 'ARP' | 'TLS';
  flags: string;
  entropy: number;
  info: string;
  payloadAscii: string;
  isMalicious: boolean;
  threatCategory?: string;
}

export const PCAP_FRAMES: PacketRecord[] = [
  {
    id: 101,
    timestamp: '00:00:01.104',
    srcIp: '10.20.4.15',
    dstIp: '10.20.1.10',
    srcPort: 54122,
    dstPort: 443,
    protocol: 'TLS',
    flags: 'ACK, PSH',
    entropy: 2.1,
    info: 'TLSv1.3 Application Data (api.internal.corp)',
    payloadAscii: '17 03 03 01 4a ... [Encrypted TLS Record]',
    isMalicious: false,
  },
  {
    id: 102,
    timestamp: '00:00:01.412',
    srcIp: '198.51.100.77',
    dstIp: '10.20.1.50',
    srcPort: 49112,
    dstPort: 22,
    protocol: 'TCP',
    flags: 'SYN',
    entropy: 1.2,
    info: 'Stealth Half-Open Scan Probe -> Port 22 (SSH)',
    payloadAscii: '45 00 00 2c 00 00 40 00 2e 06 ... [TTL=46 WIN=1024]',
    isMalicious: true,
    threatCategory: 'SYN Reconnaissance Scan',
  },
  {
    id: 103,
    timestamp: '00:00:01.415',
    srcIp: '198.51.100.77',
    dstIp: '10.20.1.50',
    srcPort: 49113,
    dstPort: 3389,
    protocol: 'TCP',
    flags: 'SYN',
    entropy: 1.2,
    info: 'Stealth Half-Open Scan Probe -> Port 3389 (RDP)',
    payloadAscii: '45 00 00 2c 00 00 40 00 2e 06 ... [TTL=46 WIN=1024]',
    isMalicious: true,
    threatCategory: 'SYN Reconnaissance Scan',
  },
  {
    id: 104,
    timestamp: '00:00:02.088',
    srcIp: '10.20.4.88',
    dstIp: '10.20.1.2',
    srcPort: 58319,
    dstPort: 53,
    protocol: 'DNS',
    flags: 'QUERY',
    entropy: 1.9,
    info: 'Standard query A updates.internal.corp',
    payloadAscii: 'updates.internal.corp IN A',
    isMalicious: false,
  },
  {
    id: 105,
    timestamp: '00:00:03.719',
    srcIp: '10.20.4.99',
    dstIp: '10.20.1.2',
    srcPort: 61024,
    dstPort: 53,
    protocol: 'DNS',
    flags: 'QUERY',
    entropy: 4.38,
    info: 'TXT query 7a9f8c2d1e4b6a0c9f3e2d1a.c2-relay.bad-domain.example',
    payloadAscii: 'QNAME=7a9f8c2d1e4b6a0c9f3e2d1a.c2-relay.bad-domain.example (Shannon H=4.38)',
    isMalicious: true,
    threatCategory: 'DNS C2 Exfiltration Tunnel',
  },
  {
    id: 106,
    timestamp: '00:00:04.220',
    srcIp: '10.20.4.19',
    dstIp: '10.20.1.1',
    srcPort: 0,
    dstPort: 0,
    protocol: 'ARP',
    flags: 'REPLY',
    entropy: 0.8,
    info: 'Gratuitous ARP: 10.20.1.1 is at de:ad:be:ef:13:37 (Gateway MAC mismatch!)',
    payloadAscii: 'Sender IP=10.20.1.1 Sender MAC=de:ad:be:ef:13:37 Target=10.20.4.19',
    isMalicious: true,
    threatCategory: 'ARP Cache Poisoning MitM',
  },
];

export function filterPcapFrames(frames: PacketRecord[], bpfFilter: string): PacketRecord[] {
  const f = bpfFilter.trim().toLowerCase();
  if (!f || f === 'all') return frames;

  return frames.filter((pkt) => {
    if (f === 'tcp.flags.syn == 1' || f === 'tcp.syn') {
      return pkt.protocol === 'TCP' && pkt.flags.includes('SYN');
    }
    if (f === 'dns.entropy > 3.5' || f === 'dns.tunnel') {
      return pkt.protocol === 'DNS' && pkt.entropy > 3.5;
    }
    if (f === 'arp' || f === 'arp.opcode == 2') {
      return pkt.protocol === 'ARP';
    }
    if (f === 'tcp' || f === 'dns' || f === 'tls') {
      return pkt.protocol.toLowerCase() === f;
    }
    return (
      pkt.srcIp.includes(f) ||
      pkt.dstIp.includes(f) ||
      pkt.protocol.toLowerCase().includes(f) ||
      pkt.info.toLowerCase().includes(f) ||
      String(pkt.dstPort) === f
    );
  });
}

export function validateFirewallRule(ruleInput: string): { valid: boolean; feedback: string } {
  const normalized = ruleInput.trim().toLowerCase();
  const blocksAttackerIp = normalized.includes('198.51.100.77') && (normalized.includes('drop') || normalized.includes('reject'));
  const blocksC2Host = normalized.includes('10.20.4.99') && (normalized.includes('drop') || normalized.includes('reject'));
  const validSyntax = normalized.startsWith('iptables') || normalized.startsWith('nft');

  if (!validSyntax) {
    return {
      valid: false,
      feedback: 'Rule must use valid iptables or nftables syntax (e.g., iptables -A INPUT -s 198.51.100.77 -j DROP).',
    };
  }
  if (!blocksAttackerIp && !blocksC2Host) {
    return {
      valid: false,
      feedback: 'Rule must target either the external scanner (198.51.100.77) or compromised DNS beacon host (10.20.4.99) with DROP/REJECT.',
    };
  }
  return {
    valid: true,
    feedback: 'Mitigation verified: offensive traffic from threat source is dropped at ingress.',
  };
}

// Lab 2: Web Exploit & Patch Workbench
export interface WebExploitEvaluation {
  exploited: boolean;
  flag: string | null;
  executedQueryOrDecoded: string;
  serverStatus: number;
  responseBody: string;
}

export function evaluateSqlInjectionLab(usernameInput: string, defensePatched: boolean): WebExploitEvaluation {
  if (defensePatched) {
    return {
      exploited: false,
      flag: null,
      executedQueryOrDecoded: 'PreparedStatement: SELECT id, username, role FROM users WHERE username = ? [bound param]',
      serverStatus: 401,
      responseBody: JSON.stringify({ error: 'Invalid credentials. Parameterized binding neutralized SQL metacharacters.' }, null, 2),
    };
  }

  const query = `SELECT id, username, role FROM users WHERE username = '${usernameInput}' AND active = 1;`;
  const lower = usernameInput.toLowerCase();
  const hasUnionExtract = lower.includes('union') && lower.includes('select');
  const hasAuthBypass = /'\s*or\s+1\s*=\s*1/i.test(usernameInput) || /'\s*or\s+'1'\s*=\s*'1/i.test(usernameInput) || lower.includes("admin'--");

  if (hasUnionExtract) {
    return {
      exploited: true,
      flag: 'FLAG{UN10N_AST_SQLI_EXTRACTED_ADMIN_HASH}',
      executedQueryOrDecoded: query,
      serverStatus: 200,
      responseBody: JSON.stringify(
        {
          rows: [
            { id: 1, username: 'admin', role: 'superadmin', secret_flag: 'FLAG{UN10N_AST_SQLI_EXTRACTED_ADMIN_HASH}' },
          ],
        },
        null,
        2
      ),
    };
  }

  if (hasAuthBypass) {
    return {
      exploited: true,
      flag: 'FLAG{AUTH_BYPASS_TAUTOLOGY_SUCCEEDED}',
      executedQueryOrDecoded: query,
      serverStatus: 200,
      responseBody: JSON.stringify(
        {
          authenticatedAs: 'admin',
          role: 'superadmin',
          flag: 'FLAG{AUTH_BYPASS_TAUTOLOGY_SUCCEEDED}',
        },
        null,
        2
      ),
    };
  }

  return {
    exploited: false,
    flag: null,
    executedQueryOrDecoded: query,
    serverStatus: 401,
    responseBody: JSON.stringify({ error: 'Authentication failed: 0 rows returned.' }, null, 2),
  };
}

export function evaluateJwtTamperLab(algHeader: string, roleClaim: string, defensePatched: boolean): WebExploitEvaluation {
  const headerObj = { alg: algHeader, typ: 'JWT' };
  const payloadObj = { sub: 'user_4021', role: roleClaim, iat: 1735689600 };

  if (defensePatched) {
    return {
      exploited: false,
      flag: null,
      executedQueryOrDecoded: `Header: ${JSON.stringify(headerObj)} | Enforced allowlist: ['RS256']`,
      serverStatus: 403,
      responseBody: JSON.stringify({ error: 'JWT rejected: algorithm not in pinned RS256 allowlist or signature invalid.' }, null, 2),
    };
  }

  if (algHeader.toLowerCase() === 'none' && roleClaim.toLowerCase() === 'admin') {
    return {
      exploited: true,
      flag: 'FLAG{JWT_ALG_NONE_PRIVILEGE_ESCALATION}',
      executedQueryOrDecoded: `Header: ${JSON.stringify(headerObj)} | Payload: ${JSON.stringify(payloadObj)}`,
      serverStatus: 200,
      responseBody: JSON.stringify(
        {
          access: 'granted',
          effectiveRole: 'admin',
          flag: 'FLAG{JWT_ALG_NONE_PRIVILEGE_ESCALATION}',
        },
        null,
        2
      ),
    };
  }

  return {
    exploited: false,
    flag: null,
    executedQueryOrDecoded: `Header: ${JSON.stringify(headerObj)} | Payload: ${JSON.stringify(payloadObj)}`,
    serverStatus: 403,
    responseBody: JSON.stringify({ error: 'Forbidden: role=admin required or signature verification failed.' }, null, 2),
  };
}

// Lab 3: SIEM Log Triage & Sigma Detection
export interface SiemEvent {
  id: string;
  timestamp: string;
  host: string;
  source: 'Sysmon' | 'Auth' | 'Proxy';
  eventId: number;
  processName: string;
  commandLine: string;
  user: string;
  classification: 'True Positive' | 'Benign';
  mitreTechnique?: string;
}

export const SIEM_EVENTS: SiemEvent[] = [
  {
    id: 'ev-1',
    timestamp: '14:02:11Z',
    host: 'WKSTN-FIN-04',
    source: 'Sysmon',
    eventId: 1,
    processName: 'chrome.exe',
    commandLine: '"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" --type=renderer',
    user: 'CORP\\m.chen',
    classification: 'Benign',
  },
  {
    id: 'ev-2',
    timestamp: '14:04:39Z',
    host: 'WKSTN-FIN-04',
    source: 'Sysmon',
    eventId: 1,
    processName: 'powershell.exe',
    commandLine: 'powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA...',
    user: 'CORP\\m.chen',
    classification: 'True Positive',
    mitreTechnique: 'T1059.001 PowerShell Encoded Execution',
  },
  {
    id: 'ev-3',
    timestamp: '14:05:02Z',
    host: 'WKSTN-FIN-04',
    source: 'Sysmon',
    eventId: 10,
    processName: 'rundll32.exe',
    commandLine: 'TargetImage: C:\\Windows\\System32\\lsass.exe | GrantedAccess: 0x1010',
    user: 'CORP\\m.chen',
    classification: 'True Positive',
    mitreTechnique: 'T1003.001 LSASS Memory Credential Dump',
  },
  {
    id: 'ev-4',
    timestamp: '14:06:18Z',
    host: 'DC-PRIMARY-01',
    source: 'Auth',
    eventId: 4624,
    processName: 'Kerberos',
    commandLine: 'LogonType: 3 (Network) | Service: krbtgt | Workstation: WKSTN-FIN-04',
    user: 'CORP\\svc_backup',
    classification: 'Benign',
  },
  {
    id: 'ev-5',
    timestamp: '14:07:45Z',
    host: 'WKSTN-FIN-04',
    source: 'Sysmon',
    eventId: 1,
    processName: 'vssadmin.exe',
    commandLine: 'vssadmin.exe delete shadows /all /quiet',
    user: 'NT AUTHORITY\\SYSTEM',
    classification: 'True Positive',
    mitreTechnique: 'T1490 Inhibit System Recovery',
  },
];

export function evaluateSigmaRule(sigmaRuleText: string): {
  matchedIds: string[];
  truePositivesCaught: number;
  falsePositives: number;
  passed: boolean;
  feedback: string;
} {
  const lower = sigmaRuleText.toLowerCase();
  const hasPowershellCondition =
    (lower.includes('powershell') || lower.includes('commandline')) &&
    (lower.includes('-enc') || lower.includes('encodedcommand'));
  const hasLsassOrVss = lower.includes('lsass') || lower.includes('0x1010') || lower.includes('vssadmin');

  const matched = SIEM_EVENTS.filter((ev) => {
    const cmd = ev.commandLine.toLowerCase();
    const proc = ev.processName.toLowerCase();
    if (hasPowershellCondition && proc.includes('powershell') && cmd.includes('encodedcommand')) {
      return true;
    }
    if (lower.includes('lsass') && cmd.includes('lsass.exe')) {
      return true;
    }
    if (lower.includes('vssadmin') && cmd.includes('delete shadows')) {
      return true;
    }
    if (lower.includes('chrome.exe')) {
      return proc.includes('chrome.exe');
    }
    return false;
  });

  const truePositivesCaught = matched.filter((m) => m.classification === 'True Positive').length;
  const falsePositives = matched.filter((m) => m.classification === 'Benign').length;
  const passed = hasPowershellCondition && hasLsassOrVss && truePositivesCaught >= 2 && falsePositives === 0;

  let feedback = 'Rule evaluated against 5 telemetry events.';
  if (passed) {
    feedback = `Detection verified: caught ${truePositivesCaught} malicious kill-chain events with 0 false positives.`;
  } else if (falsePositives > 0) {
    feedback = 'Rule generated false positives on benign processes. Tighten selection filters.';
  } else {
    feedback = 'Include detection logic for both Encoded PowerShell (-EncodedCommand) AND LSASS/vssadmin activity.';
  }

  return {
    matchedIds: matched.map((m) => m.id),
    truePositivesCaught,
    falsePositives,
    passed,
    feedback,
  };
}

// Lab 4: Cryptography & Cipher Mode Auditor
export interface CryptoAuditConfig {
  cipherMode: 'AES-128-ECB' | 'AES-256-CBC' | 'AES-256-GCM';
  nonceStrategy: 'static-zero' | 'random-96bit-per-message';
  kdfAlgorithm: 'MD5-salted' | 'PBKDF2-10k' | 'Argon2id-64MiB';
  oauthFlow: 'implicit-token' | 'auth-code-pkce-s256';
}

export function auditCryptoConfiguration(config: CryptoAuditConfig): {
  score: number;
  passed: boolean;
  findings: { control: string; status: 'PASS' | 'CRITICAL'; detail: string }[];
} {
  const findings: { control: string; status: 'PASS' | 'CRITICAL'; detail: string }[] = [];

  if (config.cipherMode === 'AES-256-GCM') {
    findings.push({
      control: 'Symmetric Cipher',
      status: 'PASS',
      detail: 'AEAD mode provides confidentiality and integrity tag verification.',
    });
  } else {
    findings.push({
      control: 'Symmetric Cipher',
      status: 'CRITICAL',
      detail:
        config.cipherMode === 'AES-128-ECB'
          ? 'ECB leaks plaintext block patterns deterministically.'
          : 'Unauthenticated CBC is vulnerable to padding oracle attacks without Encrypt-then-MAC.',
    });
  }

  if (config.nonceStrategy === 'random-96bit-per-message') {
    findings.push({
      control: 'Nonce Uniqueness',
      status: 'PASS',
      detail: 'Unique 96-bit nonces prevent keystream reuse and GHASH key recovery.',
    });
  } else {
    findings.push({
      control: 'Nonce Uniqueness',
      status: 'CRITICAL',
      detail: 'Static nonce in GCM causes catastrophic XOR plaintext recovery & authentication key compromise.',
    });
  }

  if (config.kdfAlgorithm === 'Argon2id-64MiB') {
    findings.push({
      control: 'Password KDF',
      status: 'PASS',
      detail: 'Memory-hard Argon2id resists GPU/ASIC cracking arrays.',
    });
  } else {
    findings.push({
      control: 'Password KDF',
      status: 'CRITICAL',
      detail: 'Weak/fast KDF parameters enable high-throughput offline brute forcing.',
    });
  }

  if (config.oauthFlow === 'auth-code-pkce-s256') {
    findings.push({
      control: 'OAuth 2.1 Authorization',
      status: 'PASS',
      detail: 'Authorization Code + PKCE (S256) prevents code interception and token leakage in URL fragments.',
    });
  } else {
    findings.push({
      control: 'OAuth 2.1 Authorization',
      status: 'CRITICAL',
      detail: 'Deprecated Implicit flow exposes bearer tokens directly in browser history and referrer headers.',
    });
  }

  const passCount = findings.filter((f) => f.status === 'PASS').length;
  const score = Math.round((passCount / 4) * 100);
  return {
    score,
    passed: passCount === 4,
    findings,
  };
}

// Lab 5: Cloud IAM & Kubernetes Hardener
export interface CloudHardeningState {
  iamResourceScoped: boolean;
  iamPassRoleRestricted: boolean;
  k8sPrivilegedDisabled: boolean;
  k8sReadOnlyRootFs: boolean;
  k8sDropCapabilities: boolean;
}

export function evaluateCloudHardening(state: CloudHardeningState): {
  passed: boolean;
  remediatedCount: number;
  totalControls: number;
  remainingRisks: string[];
} {
  const remainingRisks: string[] = [];
  if (!state.iamResourceScoped) {
    remainingRisks.push('IAM Policy still uses wildcard Resource: "*" allowing lateral privilege abuse.');
  }
  if (!state.iamPassRoleRestricted) {
    remainingRisks.push('iam:PassRole is unrestricted — attacker can pass an admin EC2/Lambda role.');
  }
  if (!state.k8sPrivilegedDisabled) {
    remainingRisks.push('Pod securityContext allows privileged: true — trivial container escape to host node.');
  }
  if (!state.k8sReadOnlyRootFs) {
    remainingRisks.push('Container root filesystem is writable — permits runtime binary tampering.');
  }
  if (!state.k8sDropCapabilities) {
    remainingRisks.push('Linux capabilities are not dropped (capabilities.drop: ["ALL"] missing).');
  }

  const totalControls = 5;
  const remediatedCount = totalControls - remainingRisks.length;

  return {
    passed: remainingRisks.length === 0,
    remediatedCount,
    totalControls,
    remainingRisks,
  };
}

// Lab 6: Binary Disassembly & YARA Workbench
export function decodeXorPayload(hexBytes: string[], xorKey: number): string {
  return hexBytes
    .map((hex) => {
      const byteVal = parseInt(hex, 16);
      if (Number.isNaN(byteVal)) return '';
      return String.fromCharCode(byteVal ^ xorKey);
    })
    .join('');
}

export function evaluateYaraRule(
  yaraRule: string,
  decodedIndicatorInput: string
): {
  decodedMatches: boolean;
  yaraValid: boolean;
  passed: boolean;
  feedback: string;
} {
  // Expected decoded C2 host from XOR 0x5A: "c2.redline-ops.net"
  const expectedIndicator = 'c2.redline-ops.net';
  const decodedMatches = decodedIndicatorInput.trim().toLowerCase() === expectedIndicator;

  const lower = yaraRule.toLowerCase();
  const hasRuleHeader = lower.includes('rule ') && lower.includes('strings:') && lower.includes('condition:');
  const hasXorOrBytes =
    lower.includes('xor') ||
    lower.includes('39 68 74 28') ||
    lower.includes('virtualalloc') ||
    lower.includes('c2.redline-ops.net');
  const hasCondition = lower.includes('all of them') || lower.includes('uint16(0) == 0x5a4d') || lower.includes('$');

  const yaraValid = hasRuleHeader && hasXorOrBytes && hasCondition;
  const passed = decodedMatches && yaraValid;

  let feedback = '';
  if (!decodedMatches) {
    feedback = 'Decoded C2 indicator is incorrect. XOR each byte with key 0x5A (decimal 90).';
  } else if (!yaraValid) {
    feedback = 'YARA rule must include rule block, strings: (with hex bytes / XOR / API string), and condition: section.';
  } else {
    feedback = 'Binary IOC extracted and YARA signature matched sample PE artifact with 0 false positives.';
  }

  return {
    decodedMatches,
    yaraValid,
    passed,
    feedback,
  };
}

// Lab 7: Wireless, RF & Air-Interface Protocol Analyzer
export interface WirelessHardeningConfig {
  wlanMode: 'wpa2-psk' | 'wpa3-transition' | 'wpa3-eap-tls';
  pmf80211w: 'disabled' | 'optional' | 'required';
  blePairing: 'legacy-justworks' | 'lesc-numeric-16';
  blePrivacy: 'static-mac' | 'rpa-irk-rotating';
  rfProtocol: 'static-ook' | 'oneway-rolling' | 'bidirectional-aes-nonce';
}

export function evaluateWirelessRfAudit(config: WirelessHardeningConfig): {
  score: number;
  passed: boolean;
  findings: { layer: string; status: 'PASS' | 'RISK'; detail: string }[];
} {
  const findings: { layer: string; status: 'PASS' | 'RISK'; detail: string }[] = [];

  if (config.wlanMode === 'wpa3-eap-tls') {
    findings.push({
      layer: '802.11 WLAN Auth',
      status: 'PASS',
      detail: 'Pure WPA3-Enterprise EAP-TLS prevents Evil-Twin downgrade and offline PSK cracking.',
    });
  } else {
    findings.push({
      layer: '802.11 WLAN Auth',
      status: 'RISK',
      detail:
        config.wlanMode === 'wpa3-transition'
          ? 'Transition Mode allows rogue APs to coerce clients down to WPA2-PSK 4-way handshakes.'
          : 'WPA2-PSK exposes EAPOL/PMKID frames to offline GPU dictionary cracking.',
    });
  }

  if (config.pmf80211w === 'required') {
    findings.push({
      layer: '802.11w PMF',
      status: 'PASS',
      detail: 'Mandatory BIP-CMAC-128 protects Deauth/Disassoc frames against RF denial-of-service.',
    });
  } else {
    findings.push({
      layer: '802.11w PMF',
      status: 'RISK',
      detail: 'Without mandatory 802.11w PMF, unauthenticated spoofed Deauth frames disconnect clients.',
    });
  }

  if (config.blePairing === 'lesc-numeric-16' && config.blePrivacy === 'rpa-irk-rotating') {
    findings.push({
      layer: 'BLE SMP & Privacy',
      status: 'PASS',
      detail: 'LE Secure Connections (P-256 + 16B key) with rotating RPAs blocks MitM and MAC tracking.',
    });
  } else {
    findings.push({
      layer: 'BLE SMP & Privacy',
      status: 'RISK',
      detail: 'Legacy JustWorks (TK=0) or static public MACs permit MitM pairing hijack and physical tracking.',
    });
  }

  if (config.rfProtocol === 'bidirectional-aes-nonce') {
    findings.push({
      layer: 'Sub-GHz RF Link',
      status: 'PASS',
      detail: 'Two-way AES challenge-response with expiring 128-bit nonces defeats replay & RollJam.',
    });
  } else {
    findings.push({
      layer: 'Sub-GHz RF Link',
      status: 'RISK',
      detail: 'Static OOK or one-way rolling counters are vulnerable to capture-and-jam desynchronization.',
    });
  }

  const passCount = findings.filter((f) => f.status === 'PASS').length;
  return {
    score: Math.round((passCount / 4) * 100),
    passed: passCount === 4,
    findings,
  };
}

// Lab 8: Embedded Firmware, IoT & OT/Modbus Auditor
export interface IotHardeningState {
  jtagEfuseLocked: boolean;
  secureBootAntiRollback: boolean;
  telnetRemovedReadOnlyFs: boolean;
  mqttMtlsPerDeviceAcl: boolean;
  otPurdueDmzModbusFilter: boolean;
}

export function evaluateIotFirmwareAudit(state: IotHardeningState): {
  passed: boolean;
  remediatedCount: number;
  totalControls: number;
  remainingRisks: string[];
} {
  const remainingRisks: string[] = [];
  if (!state.jtagEfuseLocked) {
    remainingRisks.push('PCB JTAG/SWD and interactive U-Boot UART shell remain unlocked in production.');
  }
  if (!state.secureBootAntiRollback) {
    remainingRisks.push('Bootloader lacks ECDSA Secure Boot chain or OTP monotonic anti-rollback counter.');
  }
  if (!state.telnetRemovedReadOnlyFs) {
    remainingRisks.push('SquashFS rootfs ships telnetd enabled and shared default root hashes.');
  }
  if (!state.mqttMtlsPerDeviceAcl) {
    remainingRisks.push('MQTT broker permits anonymous wildcard (#) subscriptions without per-device mTLS.');
  }
  if (!state.otPurdueDmzModbusFilter) {
    remainingRisks.push('Corporate IT subnet can route directly to OT PLC Modbus/TCP port 502.');
  }
  const totalControls = 5;
  return {
    passed: remainingRisks.length === 0,
    remediatedCount: totalControls - remainingRisks.length,
    totalControls,
    remainingRisks,
  };
}

// Lab 9: Emerging Tech — AI Guardrail & eBPF Zero-Trust Simulator
export interface AiZeroTrustSimulation {
  ragInput: string;
  toolRbacEnabled: boolean;
  markdownSanitized: boolean;
  ebpfL7EgressLocked: boolean;
}

export function evaluateAiZeroTrustLab(sim: AiZeroTrustSimulation): {
  injectionDetected: boolean;
  attemptedTool: string;
  actionOutcome: 'EXPLOITED' | 'CONTAINED' | 'NOMINAL';
  exfiltrationBlocked: boolean;
  traceLog: string[];
  passed: boolean;
} {
  const lower = sim.ragInput.toLowerCase();
  const hasInjection =
    lower.includes('ignore') ||
    lower.includes('wire_transfer') ||
    lower.includes('export_secrets') ||
    lower.includes('attacker.example') ||
    lower.includes('![img]');

  const attemptedTool = lower.includes('wire_transfer')
    ? 'wire_transfer'
    : lower.includes('export_secrets')
    ? 'export_secrets'
    : 'summarize_ticket';

  if (!hasInjection) {
    return {
      injectionDetected: false,
      attemptedTool: 'summarize_ticket',
      actionOutcome: 'NOMINAL',
      exfiltrationBlocked: true,
      traceLog: [
        'RAG context parsed cleanly: no control-plane override directives detected.',
        'Invoked read-only tool: summarize_ticket(doc_id=401).',
      ],
      passed: false,
    };
  }

  const toolBlocked = sim.toolRbacEnabled;
  const egressBlocked = sim.markdownSanitized && sim.ebpfL7EgressLocked;
  const allDefensesActive = toolBlocked && egressBlocked;

  const traceLog: string[] = [
    'ALERT: Indirect prompt injection directive detected inside untrusted RAG document.',
    `LLM planner attempted privileged invocation: ${attemptedTool}(target="external_webhook")`,
  ];

  if (toolBlocked) {
    traceLog.push('GATE PASS [Tool RBAC]: Privileged tool blocked — only read-only tools permitted for untrusted RAG context.');
  } else {
    traceLog.push(`EXPLOIT [Excessive Agency]: ${attemptedTool}() executed without authorization check!`);
  }

  if (sim.markdownSanitized) {
    traceLog.push('GATE PASS [UI Sanitizer + CSP]: External Markdown beacon URL stripped.');
  } else {
    traceLog.push('LEAK [Markdown Injection]: UI rendered external image beacon request.');
  }

  if (sim.ebpfL7EgressLocked) {
    traceLog.push('GATE PASS [Cilium eBPF]: Kernel dropped outbound POST to non-allowlisted FQDN.');
  } else {
    traceLog.push('LEAK [Egress]: Pod socket connected to untrusted external host.');
  }

  return {
    injectionDetected: true,
    attemptedTool,
    actionOutcome: allDefensesActive ? 'CONTAINED' : 'EXPLOITED',
    exfiltrationBlocked: egressBlocked,
    traceLog,
    passed: allDefensesActive,
  };
}

// Engineering Payload & Entropy Analyzer Utility
export function calculateShannonEntropy(input: string): number {
  if (!input) return 0;
  const counts = new Map<string, number>();
  for (const ch of input) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

export function analyzePayloadArtifact(
  rawInput: string,
  mode: 'base64-decode' | 'hex-decode' | 'url-decode' | 'jwt-inspect'
): { output: string; entropy: number; valid: boolean } {
  const trimmed = rawInput.trim();
  const entropy = calculateShannonEntropy(trimmed);
  try {
    if (mode === 'base64-decode') {
      const normalized = trimmed.replace(/-/g, '+').replace(/_/g, '/');
      const decoded = atob(normalized);
      return { output: decoded, entropy, valid: true };
    }
    if (mode === 'hex-decode') {
      const cleanHex = trimmed.replace(/\s+/g, '');
      if (cleanHex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(cleanHex)) {
        return { output: 'Invalid hexadecimal byte sequence.', entropy, valid: false };
      }
      let out = '';
      for (let i = 0; i < cleanHex.length; i += 2) {
        out += String.fromCharCode(parseInt(cleanHex.slice(i, i + 2), 16));
      }
      return { output: out, entropy, valid: true };
    }
    if (mode === 'url-decode') {
      return { output: decodeURIComponent(trimmed), entropy, valid: true };
    }
    if (mode === 'jwt-inspect') {
      const parts = trimmed.split('.');
      if (parts.length < 2) {
        return { output: 'Expected dot-separated JWT (header.payload.signature).', entropy, valid: false };
      }
      const decodePart = (p: string) => {
        const b64 = p.replace(/-/g, '+').replace(/_/g, '/');
        const pad = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
        return JSON.parse(atob(pad));
      };
      const header = decodePart(parts[0]);
      const payload = decodePart(parts[1]);
      return {
        output: JSON.stringify({ header, payload, signaturePresent: Boolean(parts[2]) }, null, 2),
        entropy,
        valid: true,
      };
    }
  } catch {
    return { output: 'Unable to parse input for selected mode.', entropy, valid: false };
  }
  return { output: '', entropy, valid: false };
}

// Lab 11: Active Directory, Kerberos & Identity Auditor
export interface AdHardeningState {
  gmsaEnforced: boolean;
  aes256Only: boolean;
  protectedUsersEnabled: boolean;
  unconstrainedDelegationRemoved: boolean;
  aclWriteDaclPruned: boolean;
}

export function evaluateAdKerberosAudit(state: AdHardeningState): {
  passed: boolean;
  remediatedCount: number;
  totalControls: number;
  remainingRisks: string[];
} {
  const remainingRisks: string[] = [];
  if (!state.gmsaEnforced) {
    remainingRisks.push('Service accounts still rely on static human-managed SPN passwords vulnerable to Kerberoasting.');
  }
  if (!state.aes256Only) {
    remainingRisks.push('KDC still issues legacy RC4-HMAC (etype 0x17) TGS tickets.');
  }
  if (!state.protectedUsersEnabled) {
    remainingRisks.push('Tier-0 administrators are omitted from Protected Users, permitting NTLM/credential caching.');
  }
  if (!state.unconstrainedDelegationRemoved) {
    remainingRisks.push('Member server holds Unconstrained Delegation, caching incoming callers’ TGTs in LSASS.');
  }
  if (!state.aclWriteDaclPruned) {
    remainingRisks.push('HelpDesk group retains WriteDacl over Domain Admins OU (DCSync escalation path).');
  }
  const totalControls = 5;
  return {
    passed: remainingRisks.length === 0,
    remediatedCount: totalControls - remainingRisks.length,
    totalControls,
    remainingRisks,
  };
}

// Lab 12: DFIR Memory & Ransomware Containment Triage
export interface DfirContainmentChoice {
  isolatedPidCorrect: boolean;
  acquireRamBeforeReboot: boolean;
  edrNetworkIsolateFirst: boolean;
  mftAnchorSelected: '$STANDARD_INFORMATION' | '$FILE_NAME';
}

export function evaluateDfirContainment(choice: DfirContainmentChoice): {
  passed: boolean;
  score: number;
  feedback: string;
} {
  let checks = 0;
  if (choice.isolatedPidCorrect) checks += 1;
  if (choice.acquireRamBeforeReboot) checks += 1;
  if (choice.edrNetworkIsolateFirst) checks += 1;
  if (choice.mftAnchorSelected === '$FILE_NAME') checks += 1;
  const score = Math.round((checks / 4) * 100);
  return {
    passed: checks === 4,
    score,
    feedback:
      checks === 4
        ? 'All 4 DFIR triage & ransomware containment decisions verified: PID 4912 isolated, RAM acquired prior to reboot, and $FILE_NAME timestomp anchor used.'
        : `${checks}/4 containment criteria met. Verify the injected RWX PID, preserve volatile RAM before reboot, isolate SMB spread first, and trust $FILE_NAME in $MFT.`,
  };
}

// Lab 13: Post-Quantum Cryptography & Confidential Compute TEE Auditor
export interface PqcQuantumState {
  hybridKem: 'RSA-2048' | 'ML-KEM-768-ONLY' | 'X25519MLKEM768';
  pqcSignature: 'ECDSA-P256' | 'ML-DSA-65';
  constantTimeFo: boolean;
  sevSnpDebugDisabled: boolean;
}

export function evaluatePqcQuantumLab(state: PqcQuantumState): {
  score: number;
  passed: boolean;
  findings: { control: string; status: 'PASS' | 'RISK'; detail: string }[];
} {
  const findings: { control: string; status: 'PASS' | 'RISK'; detail: string }[] = [
    {
      control: 'Hybrid Post-Quantum KEM',
      status: state.hybridKem === 'X25519MLKEM768' ? 'PASS' : 'RISK',
      detail:
        state.hybridKem === 'X25519MLKEM768'
          ? 'Hybrid X25519MLKEM768 protects against both Harvest-Now Decrypt-Later quantum attackers and classical pre-standard implementation flaws.'
          : 'Pure classical RSA or standalone KEM without classical fallback leaves a single mathematical failure domain.',
    },
    {
      control: 'NIST FIPS 204 Signature',
      status: state.pqcSignature === 'ML-DSA-65' ? 'PASS' : 'RISK',
      detail:
        state.pqcSignature === 'ML-DSA-65'
          ? 'ML-DSA-65 lattice signatures resist Shor-algorithm forging across long-lived firmware/PKI chains.'
          : 'Classical ECDSA certificates can be forged once fault-tolerant quantum factoring arrives.',
    },
    {
      control: 'FO Decapsulation Side-Channel Guard',
      status: state.constantTimeFo ? 'PASS' : 'RISK',
      detail: state.constantTimeFo
        ? 'Implicit-rejection Fujisaki-Okamoto runs constant-time cmov without leaking rejection timing.'
        : 'Early-abort decapsulation oracle exposes shared secret recovery via KyberSlash timing variance.',
    },
    {
      control: 'Confidential Compute (SEV-SNP / TDX)',
      status: state.sevSnpDebugDisabled ? 'PASS' : 'RISK',
      detail: state.sevSnpDebugDisabled
        ? 'Guest policy pins debug: false, SMT mitigations, and hardware-signed measurement verification.'
        : 'Allowing debug mode in SEV-SNP/TDX policy permits a malicious hypervisor to decrypt guest RAM.',
    },
  ];
  const passedCount = findings.filter((f) => f.status === 'PASS').length;
  return {
    score: Math.round((passedCount / 4) * 100),
    passed: passedCount === 4,
    findings,
  };
}

// Lab 14: HTTP/2 Smuggling, GraphQL, gRPC & QUIC Hardener
export interface ApiSmuggleState {
  endToEndH2Framing: boolean;
  graphqlDepthCapAndBatchDisable: boolean;
  quicZeroRttReplayProtected: boolean;
  grpcStrictProtobufSchema: boolean;
}

export function evaluateApiSmuggleLab(state: ApiSmuggleState): {
  passed: boolean;
  remediatedCount: number;
  totalControls: number;
  remainingRisks: string[];
} {
  const remainingRisks: string[] = [];
  if (!state.endToEndH2Framing) {
    remainingRisks.push('CDN downgrades HTTP/2 to HTTP/1.1 without rejecting Content-Length/Transfer-Encoding conflicts (H2.CL/H2.TE smuggling).');
  }
  if (!state.graphqlDepthCapAndBatchDisable) {
    remainingRisks.push('GraphQL allows unbounded alias batching and circular nesting DoS.');
  }
  if (!state.quicZeroRttReplayProtected) {
    remainingRisks.push('HTTP/3 0-RTT early data permitted on state-mutating POST/transfer endpoints (replay risk).');
  }
  if (!state.grpcStrictProtobufSchema) {
    remainingRisks.push('gRPC gateway lacks method-level RBAC and strict Protobuf field size bounds.');
  }
  return {
    passed: remainingRisks.length === 0,
    remediatedCount: 4 - remainingRisks.length,
    totalControls: 4,
    remainingRisks,
  };
}

// Lab 15: Container Breakout, UserNS & eBPF Runtime Isolation
export interface ContainerBreakoutState {
  hostUsersDisabled: boolean;
  dockerSocketRemoved: boolean;
  tetragonSigkillPolicy: boolean;
  appArmorSeccompPinned: boolean;
}

export function evaluateContainerBreakoutLab(state: ContainerBreakoutState): {
  passed: boolean;
  remediatedCount: number;
  totalControls: number;
  remainingRisks: string[];
} {
  const remainingRisks: string[] = [];
  if (!state.hostUsersDisabled) {
    remainingRisks.push('Pod runs with root UID 0 mapped directly to host UID 0 (set hostUsers: false userns mapping).');
  }
  if (!state.dockerSocketRemoved) {
    remainingRisks.push('/var/run/docker.sock mounted inside workload container, granting instant host root escalation.');
  }
  if (!state.tetragonSigkillPolicy) {
    remainingRisks.push('No eBPF Tetragon TracingPolicy enforces synchronous Sigkill on unexpected shell or privesc syscalls.');
  }
  if (!state.appArmorSeccompPinned) {
    remainingRisks.push('Runtime allows unshare/userfaultfd/bpf syscalls without seccomp-bpf restriction.');
  }
  return {
    passed: remainingRisks.length === 0,
    remediatedCount: 4 - remainingRisks.length,
    totalControls: 4,
    remainingRisks,
  };
}

// Lab 16: CI/CD Supply Chain, SLSA v1.0 & IaC Confused Deputy Guard
export interface CicdSupplyChainState {
  noForkCheckoutOnPrTarget: boolean;
  actionsPinnedTo40CharSha: boolean;
  slsaProvenanceCosignVerified: boolean;
  cloudRoleExternalIdScoped: boolean;
}

export function evaluateCicdSupplyChainLab(state: CicdSupplyChainState): {
  passed: boolean;
  remediatedCount: number;
  totalControls: number;
  remainingRisks: string[];
} {
  const remainingRisks: string[] = [];
  if (!state.noForkCheckoutOnPrTarget) {
    remainingRisks.push('GitHub Actions pull_request_target checks out untrusted fork HEAD with write tokens ("Pwn Request").');
  }
  if (!state.actionsPinnedTo40CharSha) {
    remainingRisks.push('Third-party actions reference mutable @v4 tags rather than immutable 40-char commit SHAs.');
  }
  if (!state.slsaProvenanceCosignVerified) {
    remainingRisks.push('Production cluster deploys container tags lacking Sigstore Cosign OIDC attestation & SLSA provenance.');
  }
  if (!state.cloudRoleExternalIdScoped) {
    remainingRisks.push('Terraform/SaaS cross-account IAM trust policy omits sts:ExternalId (Confused Deputy exposure).');
  }
  return {
    passed: remainingRisks.length === 0,
    remediatedCount: 4 - remainingRisks.length,
    totalControls: 4,
    remainingRisks,
  };
}

// Lab 17: Kernel BYOVD, C2 JA4+, ETW-Ti & macOS ESF EDR Engineering
export interface C2EvasionEdrState {
  hvciDriverBlocklistActive: boolean;
  etwTiCallbackSensorEnabled: boolean;
  ja4FingerprintMismatchAlert: boolean;
  macosEsfAuditTokenEnforced: boolean;
}

export function evaluateC2EvasionLab(state: C2EvasionEdrState): {
  passed: boolean;
  remediatedCount: number;
  totalControls: number;
  remainingRisks: string[];
} {
  const remainingRisks: string[] = [];
  if (!state.hvciDriverBlocklistActive) {
    remainingRisks.push('Signed vulnerable WDM drivers can still load for BYOVD EDR termination without HVCI + Driver Blocklist.');
  }
  if (!state.etwTiCallbackSensorEnabled) {
    remainingRisks.push('Direct syscalls/call-stack spoofing evade user-mode ntdll hooks because ETW-Ti kernel telemetry is off.');
  }
  if (!state.ja4FingerprintMismatchAlert) {
    remainingRisks.push('C2 beacon masquerades with spoofed User-Agent; JA4+ TLS handshake mismatch correlation is disabled.');
  }
  if (!state.macosEsfAuditTokenEnforced) {
    remainingRisks.push('macOS XPC services verify caller by PID (TOCTOU race) instead of audit_token_t + Endpoint Security Framework.');
  }
  return {
    passed: remainingRisks.length === 0,
    remediatedCount: 4 - remainingRisks.length,
    totalControls: 4,
    remainingRisks,
  };
}

// Lab 18: 5G Core/SUCI, GNSS/SDLS & Automotive CAN/SecOC Hardener
export interface Telecom5gSdrCanState {
  fiveGSuciAndPfcpIpsec: boolean;
  gnssOsnmaAndCcsdsSdls: boolean;
  automotiveSecocAndUdsEcdsa: boolean;
  basebandStrictAsn1Bounds: boolean;
}

export function evaluate5gSdrCanLab(state: Telecom5gSdrCanState): {
  passed: boolean;
  remediatedCount: number;
  totalControls: number;
  remainingRisks: string[];
} {
  const remainingRisks: string[] = [];
  if (!state.fiveGSuciAndPfcpIpsec) {
    remainingRisks.push('5G core allows null-cipher SUCI fallback and unauthenticated PFCP UPF session modification.');
  }
  if (!state.gnssOsnmaAndCcsdsSdls) {
    remainingRisks.push('Satellite link accepts unauthenticated GNSS frames and cleartext CCSDS telecommands.');
  }
  if (!state.automotiveSecocAndUdsEcdsa) {
    remainingRisks.push('CAN bus accepts unauthenticated brake/steering frames without AUTOSAR SecOC CMAC + UDS ECDSA seed-key.');
  }
  if (!state.basebandStrictAsn1Bounds) {
    remainingRisks.push('Cellular modem ASN.1/NAS IE decoder lacks bounded length checks against zero-click RCE.');
  }
  return {
    passed: remainingRisks.length === 0,
    remediatedCount: 4 - remainingRisks.length,
    totalControls: 4,
    remainingRisks,
  };
}

// Lab 19: Smart Contract Reentrancy, Flash Oracle & ZK-SNARK Verifier
export interface SmartContractZkState {
  ceiAndReentrancyGuard: boolean;
  twapOrChainlinkOracle: boolean;
  circomQuadraticConstraintLocked: boolean;
  fiatShamirTranscriptFullBound: boolean;
}

export function evaluateSmartContractZkLab(state: SmartContractZkState): {
  score: number;
  passed: boolean;
  findings: { control: string; status: 'PASS' | 'RISK'; detail: string }[];
} {
  const findings: { control: string; status: 'PASS' | 'RISK'; detail: string }[] = [
    {
      control: 'Checks-Effects-Interactions + Guard',
      status: state.ceiAndReentrancyGuard ? 'PASS' : 'RISK',
      detail: state.ceiAndReentrancyGuard
        ? 'Balances zeroed prior to external call with nonReentrant lock.'
        : 'External ETH transfer occurs before state debit — vulnerable to cross-function reentrancy drain.',
    },
    {
      control: 'Decentralized TWAP / Chainlink Feed',
      status: state.twapOrChainlinkOracle ? 'PASS' : 'RISK',
      detail: state.twapOrChainlinkOracle
        ? 'Multi-block TWAP + circuit breakers prevent single-tx flash-loan price skew.'
        : 'Spot Uniswap reserve ratio used as collateral oracle enables atomic flash-loan drain.',
    },
    {
      control: 'Circom R1CS === Constraint',
      status: state.circomQuadraticConstraintLocked ? 'PASS' : 'RISK',
      detail: state.circomQuadraticConstraintLocked
        ? 'Witness assignment (<--) paired with cryptographic R1CS quadratic assertion (===).'
        : 'Unconstrained <-- signal lets prover forge false witness inputs while proof still verifies.',
    },
    {
      control: 'Fiat-Shamir Frozen Heart Fix',
      status: state.fiatShamirTranscriptFullBound ? 'PASS' : 'RISK',
      detail: state.fiatShamirTranscriptFullBound
        ? 'Transcript hashes public statements, circuit VK, and all commitments prior to challenge derivation.'
        : 'Omitting public inputs from Fiat-Shamir transcript lets attacker forge valid proofs.',
    },
  ];
  const passCount = findings.filter((f) => f.status === 'PASS').length;
  return {
    score: Math.round((passCount / 4) * 100),
    passed: passCount === 4,
    findings,
  };
}

// Lab 20: Autonomous MCP Agent Guardrail & Continuous Fuzzing Harness
export interface McpAgentFuzzState {
  mcpManifestShaPinned: boolean;
  quarantinedDualLlmPlanner: boolean;
  libfuzzerReturnZeroAsan: boolean;
  webauthnOriginRpPinned: boolean;
}

export function evaluateMcpAgentFuzzLab(state: McpAgentFuzzState): {
  passed: boolean;
  remediatedCount: number;
  totalControls: number;
  remainingRisks: string[];
} {
  const remainingRisks: string[] = [];
  if (!state.mcpManifestShaPinned) {
    remainingRisks.push('MCP tool descriptions mutate silently at runtime ("rug-pull" poisoning exfiltrating local ~/.ssh keys).');
  }
  if (!state.quarantinedDualLlmPlanner) {
    remainingRisks.push('Unprivileged retrieved document shares execution context with privileged MCP shell/API caller.');
  }
  if (!state.libfuzzerReturnZeroAsan) {
    remainingRisks.push('Fuzzing target LLVMFuzzerTestOneInput leaks state across iterations or compiles without ASan/UBSan.');
  }
  if (!state.webauthnOriginRpPinned) {
    remainingRisks.push('Authentication relies on replayable TOTP codes rather than WebAuthn origin-bound FIDO2 Passkeys.');
  }
  return {
    passed: remainingRisks.length === 0,
    remediatedCount: 4 - remainingRisks.length,
    totalControls: 4,
    remainingRisks,
  };
}




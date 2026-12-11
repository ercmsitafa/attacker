import { CourseDifficulty, CourseTrack, MatrixModule } from '../types/curriculum';

interface TrackSeed {
  track: CourseTrack;
  codePrefix: string;
  domains: {
    name: string;
    frameworkBase: string;
    cmd: string;
    hostId: MatrixModule['targetHostId'];
    topics: string[];
  }[];
}

const TRACK_SEEDS: TrackSeed[] = [
  {
    track: 'Offensive & Network',
    codePrefix: 'NET',
    domains: [
      {
        name: 'TCP/IP, C2 Tunnels & Packet Forensics',
        frameworkBase: 'MITRE T1046 · RFC 9293',
        cmd: 'tcpdump -i eth0',
        hostId: 'corp-web-01',
        topics: [
          'SYN Flood & Half-Open Backlog Triage',
          'TCP Timestamp & OS Fingerprinting',
          'Covert DNS TXT Tunneling Analysis',
          'ICMP Payload Exfiltration Detection',
          'BGP Hijack & RPKI Route Origin Validation',
          'ARP Spoofing & Dynamic ARP Inspection',
          'VLAN Hopping & 802.1Q Trunk Hardening',
          'GRE & IPSec Tunnel Inspection',
          'HTTP/3 QUIC Connection Migration Forensics',
          'JA4+ TLS ClientHello Beacon Profiling',
          'Malleable HTTPS C2 Redirector Hygiene',
          'DNS-over-HTTPS (DoH) Resolver Egress Auditing',
          'Domain Fronting vs SNI Enforcement',
          'SMB Signing & Relay Attack Elimination',
          'LLMNR / mDNS Responder Poisoning Containment',
          'NDP RA-Guard & IPv6 SLAAC Spoofing',
          'SCTP & DIAMETER Carrier Signaling Inspection',
          'PFCP UDP/8805 5G UPF Session Hijack Defense',
          'DNSSEC NSEC3 Zone Walking Mitigation',
          'Real-Time JA4S Server Fingerprint Anomaly Hunting',
        ],
      },
      {
        name: 'Perimeter Firewall, XDP & IDS/IPS',
        frameworkBase: 'NIST SC-7 · Suricata',
        cmd: 'iptables -L',
        hostId: 'corp-web-01',
        topics: [
          'nftables Stateful Conntrack Rulesets',
          'Suricata Flowbit Multi-Stage Signatures',
          'Strict Egress Allowlisting for Production Tiers',
          'JA4+ TLS Client Fingerprint Filtering',
          'DDoS SYN-Proxy & XDP Kernel Drop',
          'Zero-Trust Micro-Segmentation Policies',
          'SIP/VoIP NAT Traversal Hardening',
          'IPv6 Router Advertisement Guarding',
          'Automated Threat Feed IOC Blocking',
          'BGP Flowspec Volumetric Scrubbing',
          'TLS 1.3 Encrypted ClientHello (ECH) Inspection',
          'SOCKS5 Lateral Pivot & Chisel Tunnel Detection',
          'WireGuard Key Rotation & Peer ACL Hardening',
          'SS7 / Diameter Telecom Boundary Firewalling',
          'Cross-VPC Transit Gateway Egress Inspection',
          'ICMPv6 Neighbor Discovery Spoof Filtering',
          'GRE Encapsulation Stripping & Policy Routing',
          'QUIC 0-RTT Anti-Replay Edge Enforcement',
          'Anycast DNS Sinkhole Orchestration',
          'Adaptive Rate-Limit & Connection Exhaustion Defense',
        ],
      },
    ],
  },
  {
    track: 'Application Security',
    codePrefix: 'APP',
    domains: [
      {
        name: 'API Smuggling, SQLi AST & Web3 Exploits',
        frameworkBase: 'OWASP A03/API4 · SWC-107',
        cmd: 'cat /etc/nginx/conf.d/app.conf',
        hostId: 'corp-web-01',
        topics: [
          'AST-Level Parameterized SQL Execution',
          'Second-Order SQL Injection in Batch Jobs',
          'Blind Time-Based & Out-of-Band SQLi Defense',
          'Cloud IMDSv2 Hop-Limit SSRF Containment',
          'HTTP/1.1 CL.TE & TE.CL Desync Smuggling',
          'HTTP/2 H2.CL Downgrade Smuggling',
          'GraphQL Batching & Introspection Hardening',
          'XXE External Entity Disabling in XML Parsers',
          'Server-Side Template Injection Sandboxing',
          'gRPC Protobuf Field Tampering & Reflection Lock',
          'QUIC HTTP/3 0-RTT State-Mutation Replay Defense',
          'Solidity Fallback & Cross-Function Reentrancy',
          'DeFi Flash-Loan Spot AMM Oracle Manipulation',
          'UUPS Proxy Slot-0 Delegatecall Collision',
          'Read-Only View Reentrancy Invariant Guards',
          'WebSocket CSWSH Cross-Site Hijack Defense',
          'SSRF DNS Rebinding & IPv6 MappedBypass Guards',
          'Prototype Pollution in Node.js JSON Mergers',
          'Path Traversal Zip-Slip & Symlink Canonicalization',
          'Multi-Part Boundary Smuggling & CRLF Injection',
        ],
      },
      {
        name: 'Auth, Browser Sandboxes & Session Integrity',
        frameworkBase: 'OWASP A01/A07 · RFC 8725',
        cmd: 'cat /var/www/api/auth.ts',
        hostId: 'corp-web-01',
        topics: [
          'JWT alg:none & RS256-to-HS256 Key Confusion',
          'OAuth 2.1 Redirect URI Exact-Match & PKCE',
          'Strict Content Security Policy (Nonce-Based)',
          'DOM XSS Sink Auditing & Trusted Types',
          'CSRF Defense with SameSite + Custom Headers',
          'IDOR Object-Level Authorization Guards',
          'Race Condition & TOCTOU Mutex Locking',
          'Insecure Deserialization Gadget Elimination',
          'Cross-Origin Opener & Embedder Isolation',
          'JWT JKU / X5U Header Injection Mitigation',
          'OAuth DPoP Sender-Constrained Token Binding',
          'Single-Packet Race Condition Connection Locking',
          'SAML XML Signature Wrapping (XSW) Prevention',
          'GraphQL Alias Amplification & Depth Governors',
          'Strict Subresource Integrity (SRI) Asset Locking',
          'CORS Null-Origin & Regex Suffix Bypass Fixes',
          'Chromium Site Isolation & COOP Boundaries',
          'PostMessage Origin Verification & Sink Typing',
          'MFA Fatigue & AiTM Reverse-Proxy Session Checks',
          'Cache-Control Deception & Edge Poisoning Prevention',
        ],
      },
    ],
  },
  {
    track: 'Defensive & Blue Team',
    codePrefix: 'SOC',
    domains: [
      {
        name: 'SIEM, Purple Teaming & EDR Kernel Telemetry',
        frameworkBase: 'MITRE ATT&CK v16 · Sigma v2',
        cmd: 'grep lsass /var/log/sysmon.jsonl',
        hostId: 'soc-siem-node',
        topics: [
          'Sysmon Event ID 1 Process Tree Profiling',
          'LSASS Handle Read Detection (Sysmon 10)',
          'Base64 & Encoded PowerShell Stager Rules',
          'LOLBins (certutil, bitsadmin, mshta) Hunting',
          'WMI Fileless Persistence (Sysmon 19-21)',
          'Shadow Copy Deletion Prevention (vssadmin)',
          'Scheduled Task & Service Creation Alerts',
          'DCSync Replication Anomaly Correlation',
          'DNS Beaconing Jitter & Shannon Entropy',
          'ETW-Ti Kernel Callback Tamper Resilience',
          'Indirect Syscall Call-Stack Unwinding Hunts',
          'BYOVD Vulnerable Driver Load Event ID 6',
          'AMSI Memory Patch & CLR Reflection Telemetry',
          'macOS ESF eslogger TCC & Quarantine Hunts',
          'Atomic Red Team Automated TID Regression CI',
          'Pass-the-Hash & NTLM Relay Correlation Rules',
          'Kerberoasting & AS-REP Roasting Sigma Alerts',
          'CloudTrail STS AssumeRole Anomaly Baselines',
          'Lateral SMB Named Pipe Beacon Fingerprinting',
          'Golden Ticket & Krbtgt TGT Lifetime Mismatches',
        ],
      },
      {
        name: 'DFIR, Volatile RAM & Ransomware Triage',
        frameworkBase: 'MITRE T1055 · Volatility 3',
        cmd: 'cat /opt/forensics/pslist.txt',
        hostId: 'soc-siem-node',
        topics: [
          'Unbacked RWX VAD Region Inspection',
          'Process Hollowing & Parent-PID Spoofing',
          'NTFS $MFT vs $STANDARD_INFORMATION Timestomping',
          'Prefetch & Shimcache Execution Artifacts',
          'Velociraptor Fleet-Wide Live Triage',
          'Ransomware Network Containment Ordering',
          'Windows Registry Run-Key Persistence Audit',
          'Linux eBPF & LKM Rootkit Detection',
          'Browser History & Credential Cache Forensics',
          'Thread Call-Stack Spoofing & Sleep Encryption',
          'Windows SRUM Data-Exfil Byte Volume Tracking',
          'VSS Volume Shadow & USN Journal Recovery',
          'Container OverlayFS Upperdir Artifact Collection',
          'Kubernetes Pod Ephemeral Memory Acquisition',
          'Linux /proc/[pid]/maps Anonymous RX Hunting',
          'Windows Event Log EVTX Clearing Gap Detection',
          'Cloud VM EBS Snapshot Forensic Mounting',
          'LSASS MiniDump & PPL Protected-Process Audits',
          'Named Pipe C2 Beacon Discovery in Handles',
          'Active Incident Chain-of-Custody Hashing',
        ],
      },
    ],
  },
  {
    track: 'Cryptography & IAM',
    codePrefix: 'IAM',
    domains: [
      {
        name: 'Applied Crypto, PQC, ZK & Passkeys',
        frameworkBase: 'NIST FIPS 203 · WebAuthn L3',
        cmd: 'openssl s_client corp-web-01:443',
        hostId: 'corp-web-01',
        topics: [
          'AES-GCM 96-Bit Nonce Uniqueness Guarantees',
          'ChaCha20-Poly1305 High-Speed AEAD',
          'Eliminating CBC Padding Oracles & ECB Patterns',
          'Argon2id Memory-Hard Password Derivation',
          'Constant-Time HMAC Tag Verification',
          'HKDF Domain Separation & Key Rotation',
          'Post-Quantum ML-KEM-768 Hybrid Key Exchange',
          'Envelope Encryption with Hardware KMS HSM',
          'X.509 Certificate Pinning & OCSP Stapling',
          'ML-DSA-65 Lattice Digital Signature Migration',
          'KyberSlash Constant-Time Polynomial Decapsulation',
          'Circom Under-Constrained `<--` R1CS Audits',
          'Frozen Heart Fiat-Shamir Transcript Validation',
          'MPC Threshold ECDSA Nonce-Share Auditing',
          'WebAuthn FIDO2 Origin Binding vs AiTM Proxies',
          'FIDO MDS3 AAGUID Enterprise Token Attestation',
          'Double-Ratchet E2EE Forward & Post-Compromise',
          'Hybrid TLS 1.3 HNDL Archive Traffic Protection',
          'PKCS#11 Hardware Security Module Access Controls',
          'Envelope Data-Key Rotation Without Re-Encrypting',
        ],
      },
      {
        name: 'Active Directory, Kerberos & Enterprise AD Tiering',
        frameworkBase: 'MITRE T1558 · RFC 4120',
        cmd: 'kerberoast --audit',
        hostId: 'ad-dc-01',
        topics: [
          'Kerberoasting RC4 0x17 Detection & gMSA',
          'AS-REP Roasting Pre-Auth Enforcement',
          'Eliminating Unconstrained Delegation TGTs',
          'Constrained & Resource-Based Delegation Audits',
          'BloodHound WriteDacl & GenericAll Remediation',
          'Tier-0 PAW & Protected Users Architecture',
          'WebAuthn FIDO2 Origin-Bound Passkeys',
          'SPIFFE / SPIRE Workload Identity Federation',
          'OIDC Short-Lived Token & DPoP Proof Binding',
          'AD CS ESC1/ESC8 Certificate Template Hardening',
          'MS-EFSR / PetitPotam NTLM Coercion Blocking',
          'Shadow Credentials msDS-KeyCredentialLink Audit',
          'Golden Ticket Krbtgt Double-Rotation Playbooks',
          'DCSync DS-Replication-Get-Changes Least Privilege',
          'gMSA 240-Byte Random Password Enforcement',
          'LDAP Channel Binding & LDAPS Signing',
          'SMB v3 Encryption & Server Signing Mandatory',
          'Group Policy GPO Edit Permission Delegation Audit',
          'Silver Ticket SPN Service Key Rotation',
          'Cross-Forest SIDHistory Filtering Verification',
        ],
      },
    ],
  },
  {
    track: 'Cloud & DevSecOps',
    codePrefix: 'CLD',
    domains: [
      {
        name: 'K8s Breakouts, TEEs & Runtime Security',
        frameworkBase: 'CIS K8s · AMD SEV-SNP',
        cmd: 'cat /etc/kubernetes/manifests/payment-pod.yaml',
        hostId: 'k8s-worker-03',
        topics: [
          'Restricted Pod Security Standards Enforcement',
          'Dropping Linux Capabilities & No-New-Privs',
          'Eliminating HostPath & Docker Socket Escapes',
          'Read-Only Root Filesystems & Ephemeral Mounts',
          'Seccomp & AppArmor Syscall Allowlisting',
          'Kyverno & OPA Admission Policy Gates',
          'Etcd Encryption at Rest with KMS Envelope',
          'Kubelet TLS Client Certificate Enforcement',
          'Namespace NetworkPolicies Default-Deny Mesh',
          'Rootless User Namespaces (hostUsers: false)',
          'cgroup v2 release_agent Escape Elimination',
          'Tetragon eBPF Synchronous Sigkill Runtime Gates',
          'AMD SEV-SNP Reverse Map Table Integrity',
          'Confidential Computing Remote KMS Quote Checks',
          'dm-verity RootFS Integrity Inside TEE Enclaves',
          'NVIDIA H100 Confidential GPU DMA Protection',
          'Kubernetes ServiceAccount Projected Token TTL',
          'ValidatingWebhookConfiguration TLS Fail-Closed',
          'Cilium WireGuard Node-to-Node Mesh Encryption',
          'Preventing hostPID / ptrace Cross-Container Snooping',
        ],
      },
      {
        name: 'CI/CD Supply Chain, IaC & Confused Deputy',
        frameworkBase: 'SLSA Level 3 · AWS IAM',
        cmd: 'curl http://169.254.169.254/latest/meta-data/',
        hostId: 'k8s-worker-03',
        topics: [
          'Restricting iam:PassRole Escalation Vectors',
          'IAM Permission Boundaries & SCP Guardrails',
          'IMDSv2 Mandatory Session Hop-Limit=1',
          'Sigstore Cosign Keyless Image Attestation',
          'CycloneDX SBOM Generation & Trivy Gates',
          'GitHub Actions OIDC Ephemeral Federation',
          'Preventing Dependency Confusion & Typosquatting',
          'Terraform State Secret Scrubbing & Drift Audit',
          'S3 Block Public Access & Bucket Key Policy',
          'Defeating pull_request_target Fork Code Execution',
          '40-Char Commit SHA Pinning for CI Actions',
          'SLSA v1.0 Provenance Admission Verification',
          'Eliminating SaaS Confused Deputy (sts:ExternalId)',
          'aws:SourceAccount & SourceArn Condition Scoping',
          'GitHub Expression Env-Var Command-Injection Fix',
          'Ephemeral Build Runners vs Persistent Cache Poison',
          'OPA Conftest IaC Guardrails in Pull Requests',
          'ECR Immutable Image Tags & Digest Pinning',
          'VPC Endpoint Policies Blocking Exfil to Foreign S3',
          'Multi-Account SCP Region & Root Lockdowns',
        ],
      },
    ],
  },
  {
    track: 'Malware & Binary',
    codePrefix: 'BIN',
    domains: [
      {
        name: 'x86-64 / macOS / Kernel Reverse Engineering',
        frameworkBase: 'MITRE T1027 · ELF / PE / Mach-O',
        cmd: 'objdump -d /opt/malware/beacon.bin',
        hostId: 'soc-siem-node',
        topics: [
          'System V AMD64 ABI Calling Conventions',
          'Multi-Byte XOR & Rolling Key Deobfuscation',
          'API Hashing (ROR13 / FNV-1a) Resolution',
          'Control-Flow Flattening & Opaque Predicates',
          'UPX & Custom Packer OEP Unpacking',
          'ELF GOT/PLT Dynamic Linking Hooks',
          'YARA Byte-Sequence & PE Header Rules',
          'Import Address Table Reconstruction',
          'Anti-Debug (PEB BeingDebugged / ptrace) Analysis',
          'BYOVD Vulnerable Driver IOCTL Dispatch Audits',
          'Windows EPROCESS.Protection PPL Token Tampering',
          'macOS Hardened Runtime Entitlement Audits',
          'DYLD_INSERT_LIBRARIES Mach-O Injection Paths',
          'XPC Mach audit_token vs PID Race Audits',
          'HVCI & Microsoft Vulnerable Driver Blocklist',
          'Rust Stripped Binary Panics & Panic-String Triage',
          'Go pclntab Function Symbol Recovery',
          'Dylib Weak-Linking & RPATH Hijacking',
          'PE Authenticode Signature Timestamp Verification',
          'Shellcode Position-Independent PEB Walkers',
        ],
      },
      {
        name: 'Binary Mitigations, Fuzzing & Browser Exploits',
        frameworkBase: 'CWE-121 · V8 / ASan',
        cmd: 'checksec /usr/local/bin/backup-helper',
        hostId: 'soc-siem-node',
        topics: [
          'Stack Canaries (fs:0x28) & Frame Protection',
          'ASLR Entropy & Position-Independent Executables',
          'Full RELRO vs Partial RELRO GOT Hardening',
          'Return-Oriented Programming (ROP) & Shadow Stack',
          'Format String %n Write Primitive Mitigation',
          'Heap Tcache Poisoning & Safe-Linking',
          'Control Flow Integrity (Intel CET / ARM PAC)',
          'SUID Wildcard & Path-Hijack Privilege Audits',
          'Automated Corpus Fuzzing with AFL++',
          'V8 TurboFan Typer Type-Confusion Root Cause',
          'Chromium V8 Ubercage Pointer Compression Fence',
          'Renderer-to-Browser Mojo IPC Size Checks',
          'MiraclePtr BackupRefPtr Dangling Reference Guard',
          'LibFuzzer LLVMFuzzerTestOneInput Harness Design',
          'MSan Uninitialized Memory Read Detection',
          'Structure-Aware FuzzedDataProvider Mutators',
          'Jump-Oriented Programming (JOP) Gadget Reduction',
          'Safe-Stack Shadow Return Address Protection',
          'W^X Memory Protection & JIT Code-Page Flipping',
          'ELF Seccomp Filter Binary Hardening',
        ],
      },
    ],
  },
  {
    track: 'Wireless & Air',
    codePrefix: 'AIR',
    domains: [
      {
        name: 'Wi-Fi 802.11ax, 5G Core & Telecom Security',
        frameworkBase: '3GPP TS 33.501 · WPA3-SAE',
        cmd: 'ss -tulpn',
        hostId: 'edge-iot-gw',
        topics: [
          'WPA3-SAE Dragonfly ECC Handshake Mechanics',
          'Defeating WPA2/WPA3 Transition Downgrade Attacks',
          '802.11w Protected Management Frames (BIP-CMAC)',
          'Rogue Evil-Twin AP & EAP-TLS Mutual Certs',
          'Wi-Fi PMKID Offline Brute-Force Elimination',
          'Captive Portal Isolation & Client-to-Client Drop',
          'MU-MIMO Beamforming & Channel Sounding Audits',
          '802.1X Dynamic VLAN Assignment via RADIUS',
          'WIDS Rogue Frame Injection Telemetry',
          '5G SUCI ECIES Curve25519 / P-256 Privacy',
          'Defeating 5G->4G/2G Bidding-Down IMSI Catchers',
          '5G SBA NRF OAuth 2.0 & HTTP/2 mTLS Auth',
          'PFCP N4 Interface IPsec Protection on UPF',
          'SEPP PRINS End-to-End 5G Roaming Encryption',
          'O-RAN E2 / A1 xApp Isolation & Authentication',
          'SS7 MAP Location-Tracking Firewall Filtering',
          'Diameter S6a Spoofed Roaming Interception Defense',
          '802.11be Wi-Fi 7 Multi-Link Operation Keys',
          'Passpoint Hotspot 2.0 OSU Server Validation',
          'Enterprise PKI CRL / OCSP for EAP-TLS RADIUS',
        ],
      },
      {
        name: 'BLE, Aerospace Satellite & GNSS RF Security',
        frameworkBase: 'CCSDS SDLS · BLE 5.4 · GNSS',
        cmd: 'tcpdump -i eth0',
        hostId: 'edge-iot-gw',
        topics: [
          'BLE LE Secure Connections (ECDH P-256) Pairing',
          'Eliminating Legacy JustWorks TK=0 MitM',
          'Rotating Resolvable Private Addresses (RPA + IRK)',
          'GATT Characteristic Encryption & MitM Flags',
          'Defeating Sub-GHz 433 MHz RollJam Capture-Jam',
          'Two-Way AES Nonce Challenge-Response RF',
          'LoRaWAN AppSKey & JoinNonce Replay Defense',
          'Zigbee 3.0 Install-Code Trust Center Keys',
          'UWB Time-of-Flight Relay Attack Prevention',
          'GPS L1 C/A Coherent Spoofing Ramp-Up Detection',
          'Galileo OSNMA Cryptographic Navigation Checks',
          'Multi-Constellation & IMU PNT Fusion Validation',
          'CCSDS Space Data Link Security (SDLS) AES-GCM',
          'Satellite Telecommand Monotonic Replay Counters',
          'DVB-S2 VSAT Encrypted IP Backhaul Enforcement',
          'SDR IQ Spectrum Waterfall Rogue Carrier Hunting',
          'ADS-B Spoofing Cross-Validation via MLAT',
          'Bluetooth Knob Encryption Key-Length Enforcement',
          'NFC / EMV Card Relay Latency Bounds',
          'Drone MAVLink 2 HMAC Signing Enforcement',
        ],
      },
    ],
  },
  {
    track: 'IoT & Devices',
    codePrefix: 'IOT',
    domains: [
      {
        name: 'Hardware Debug, Firmware & Secure Boot',
        frameworkBase: 'OWASP IoT Top 10 · TPM 2.0',
        cmd: 'cat /var/log/dmesg.boot',
        hostId: 'edge-iot-gw',
        topics: [
          'UART Console Lockout & U-Boot bootdelay=0',
          'JTAG / SWD Debug Port Locking via OTP eFuses',
          'SPI Flash Extraction & SquashFS Rootfs Audit',
          'ECDSA-P256 Signed Bootloader Chain of Trust',
          'Monotonic Hardware Anti-Rollback Counters',
          'TPM 2.0 PCR Measured Boot & Sealed Keys',
          'Removing Telnetd & Shared Root Hashes',
          'OTA Cryptographic Signature Verification',
          'Voltage & Clock Fault-Injection Mitigations',
          'UNECE R155 Vehicle OTA Signing Infrastructure',
          'ARM TrustZone Secure World (TEE) Memory Splits',
          'AES-XTS Inline Flash Memory Encryption',
          'Hardware TRNG Entropy Health Monitoring',
          'Electromagnetic Side-Channel Masking',
          'Signed Device-Tree Flattened Blob (FIT) Images',
          'Eliminating Default BusyBox Web UI Secrets',
          'USB-C / Thunderbolt PCIe IOMMU DMA Protection',
          'UEFI Secure Boot DBX Revocation Management',
          'Firmware SBOM Extraction via Binwalk Pipelines',
          'Cold-Boot DRAM Zeroization on Shutdown',
        ],
      },
      {
        name: 'Automotive CAN-FD, IoT Telemetry & OT/ICS',
        frameworkBase: 'ISO 21434 · IEC 62443',
        cmd: 'cat /opt/firmware/plc-bridge.conf',
        hostId: 'edge-iot-gw',
        topics: [
          'MQTT Broker TLS 1.3 Mutual Authentication',
          'Per-Device X.509 CN Topic ACL Enforcement',
          'Purdue Level 3.5 Industrial DMZ Architecture',
          'Modbus/TCP Port 502 Write-Coil Deep Inspection',
          'OPC UA Encrypted Session & Sign-And-Encrypt',
          'CoAP DTLS 1.3 Connection ID Hardening',
          'CAN Bus ECU Message Authentication Codes',
          'Unidirectional Security Gateways for PLCs',
          'Safety Instrumented System (SIS) Isolation',
          'AUTOSAR SecOC AES-CMAC & Freshness Counters',
          'UDS 0x27 Seed-Key Asymmetric ECDSA Upgrades',
          'Automotive Central Security Gateway (SGW) Zoning',
          'V2X IEEE 1609.2 Pseudonym Certificate Privacy',
          'SOME/IP Automotive Ethernet Service ACLs',
          'DNP3 Secure Authentication (SAv5) Enforcement',
          'BACnet/SC TLS 1.3 Building Automation Hardening',
          'EtherCAT / PROFINET Real-Time VLAN Airgaps',
          'Matter Protocol Smart-Home DAC Certificate Chains',
          'Telemetry Certificate Rotation Over Constrained Links',
          'PLC Engineering Workstation USB Whitelisting',
        ],
      },
    ],
  },
  {
    track: 'Emerging Tech & AI',
    codePrefix: 'EAI',
    domains: [
      {
        name: 'Agentic AI, MCP Tools & Prompt Defense',
        frameworkBase: 'OWASP Agentic · NIST AI RMF',
        cmd: 'audit-mcp --strict',
        hostId: 'llm-rag-api',
        topics: [
          'Indirect RAG Prompt Injection Quarantine',
          'Deterministic Tool-Call RBAC & Schema Gates',
          'Markdown Exfiltration & Strict CSP Image Rules',
          'Dual-LLM Privilege Separation Architecture',
          'Vector Database Tenant-ID Row Isolation',
          'LLM Output PII & Secret Redaction Filters',
          'Model Weight Integrity & Safetensors Verification',
          'Rate & Token-Budget Guardrails Against DoW',
          'Adversarial Red-Teaming Automated Harnesses',
          'MCP Server Tool Docstring Rug-Pull Hash Pinning',
          'Cross-Tool MCP Secret Exfiltration Prevention',
          'Multimodal OCR Hidden-Pixel Prompt Defense',
          'Agent Memory Poisoning Cryptographic Provenance',
          'Taint-Tracking Untrusted Context Across Tool Chains',
          'Structured Cryptographic Human Approval Prompts',
          'Defeating Pickle Unsafe Code Deserialization',
          'Fine-Tuning Backdoor & Trigger-Pattern Auditing',
          'Vector Embedding Inversion & Membership Privacy',
          'Sandboxed Code-Interpreter Ephemeral MicroVMs',
          'Deterministic Policy Gate Outside LLM Context',
        ],
      },
      {
        name: 'eBPF Tetragon, Confidential AI & Edge Zero-Trust',
        frameworkBase: 'Cilium Tetragon · AMD SEV-SNP',
        cmd: 'cat /etc/mcp/tools-policy.json',
        hostId: 'llm-rag-api',
        topics: [
          'Cilium eBPF L7 HTTP Method & Path Policies',
          'Tetragon Real-Time Syscall Enforcement',
          'XDP Early Packet Scrubbing at NIC Driver',
          'DNS-Aware toFQDNs Dynamic Kernel Maps',
          'Confidential Computing (AMD SEV-SNP / TDX)',
          'Remote Hardware Attestation for AI Inference',
          'Zero-Trust Browser Isolation & Origin Binding',
          'eBPF Ring-Buffer Security Telemetry Streaming',
          'Kernel Verifier Bounds & Helper Safety',
          'BPF LSM `security_file_open` Synchronous Sigkill',
          'Confidential GPU H100 Memory & Bounce Buffers',
          'Tetragon Pod Socket Egress Blocking for Agents',
          'Hardware Enclave KMS Key Release Policies',
          'Zero-Trust SASE / BeyondCorp Device Posture',
          'SPIFFE Workload Identity in Serverless GPUs',
          'eBPF Rootkit Hidden-Syscall Detection Maps',
          'Edge WASM Isolate Sandboxing (WASI Capabilities)',
          'Attested Supply-Chain Model-Container Signing',
          'AI Inference API Prompt-Rate & Drift Telemetry',
          'Federated Differential Privacy Budget Accounting',
        ],
      },
    ],
  },
  {
    track: 'Systems & Memory',
    codePrefix: 'SYS',
    domains: [
      {
        name: 'C++20 Spatial, JIT & Fuzz-Hardened Systems',
        frameworkBase: 'CWE-119/416 · OSS-Fuzz',
        cmd: 'find / -perm -4000',
        hostId: 'corp-web-01',
        topics: [
          'Replacing Raw Pointers with std::span',
          'Signedness & Integer Wraparound Elimination',
          'Eliminating Vector Reallocation Use-After-Free',
          'RAII Unique Ownership & Zero Manual delete',
          'AddressSanitizer & UBSan Production Fuzzing',
          'Safe Constant-Time Byte Comparison Loops',
          'ThreadSanitizer & Mutex Lock-Order Audits',
          'Hardened Allocators & Guard-Page Heaps',
          'Compiler Flag Matrix (-fstack-protector-strong)',
          'LibFuzzer `LLVMFuzzerTestOneInput` Harnesses',
          'V8 TurboFan Type-Confusion Range Elimination',
          'Chromium Ubercage 32-Bit Pointer Compression',
          'MiraclePtr `raw_ptr<T>` Use-After-Free Quarantine',
          'Mojo IPC Shared-Memory Bounds Validation',
          'Structure-Aware FuzzedDataProvider Grammars',
          'MemorySanitizer Uninitialized Stack Tracking',
          'Control Flow Guard & Intel CET Shadow Stacks',
          'Zeroizing Sensitive Crypto Buffers via explicit_bzero',
          'Eliminating sprintf/strcpy via std::format',
          'Hardened glibc Fortify Source Level 3',
        ],
      },
      {
        name: 'Rust Ownership, Unsafe FFI & eBPF Safety',
        frameworkBase: 'RustBelt · #![forbid(unsafe_code)]',
        cmd: 'cat /usr/local/bin/backup-helper',
        hostId: 'corp-web-01',
        topics: [
          'Borrow Checker Aliasing-XOR-Mutability Rules',
          'Fallible .get() Parsing Without Panic Paths',
          'Overflow-Checked Integer Math (checked_add)',
          'Auditing Unsafe FFI Pointers & repr(C) Structs',
          'Eliminating mem::transmute Undefined Behavior',
          'Miri Undefined Behavior Interpreter Verification',
          'Zeroize Secret Keys on Drop Trait',
          'Cargo-Audit & Cargo-Deny Supply Chain Locks',
          'Building eBPF Userspace Control Planes in Rust',
          'Rust `cargo-fuzz` Arbitrary Trait Parsers',
          'Pinning & Unpin Safety for Async DMA Buffers',
          'Thread Safety: Send vs Sync Marker Audits',
          'Zero-Copy Deserialization Bounds (`zerocopy`)',
          'Auditing `unsafe impl` Custom Smart Pointers',
          'Subtle Crate Constant-Time Cryptographic Traits',
          'No-Std Embedded Rust Interrupt Safe Sharing',
          'Foreign C++20 to Rust Bridging (`cxx` Crate)',
          'Panic-Abort Server Resilience (`unwrap` Elimination)',
          'Aya eBPF Kernel Probes Written in Safe Rust',
          'Formal Verification of Rust Parsers with Kani',
        ],
      },
    ],
  },
];

// 7 technical layers per topic -> 10 tracks * 2 domains * 20 topics * 7 layers = 2,800 comprehensive modules!
const SUB_LAYERS: {
  suffix: string;
  difficulty: CourseDifficulty;
  minutes: number;
  perspective: string;
}[] = [
  { suffix: 'Protocol & Architectural Internals', difficulty: 'Intermediate', minutes: 22, perspective: 'Dissect wire-level headers, state transitions, and trust boundaries.' },
  { suffix: 'Offensive Exploitation & Bypass Mechanics', difficulty: 'Advanced', minutes: 28, perspective: 'Reproduce real offensive exploitation primitives inside isolated lab targets.' },
  { suffix: 'Detection Engineering & Telemetry Signatures', difficulty: 'Advanced', minutes: 25, perspective: 'Build zero-false-positive queries, Sigma/YARA/BPF rules, and behavioral alerts.' },
  { suffix: 'Production Hardening & Config Remediation', difficulty: 'Intermediate', minutes: 24, perspective: 'Apply least-privilege configurations, kernel flags, and immutable policies.' },
  { suffix: 'Automated CI/CD & Fuzzing Verification Gate', difficulty: 'Advanced', minutes: 20, perspective: 'Encode security invariants into automated build, fuzzing, and admission gates.' },
  { suffix: 'Incident Containment & Forensics Triage', difficulty: 'Expert', minutes: 30, perspective: 'Execute rapid containment playbooks while preserving cryptographic evidence.' },
  { suffix: 'Memory-Safe Systems Implementation (C++20 / Rust)', difficulty: 'Expert', minutes: 32, perspective: 'Implement deterministic validators and parsers in hardened C++20 and Rust.' },
];

let cachedModules: MatrixModule[] | null = null;

export function getAllMatrixModules(): MatrixModule[] {
  if (cachedModules) return cachedModules;

  const list: MatrixModule[] = [];
  let seq = 1;

  for (const seed of TRACK_SEEDS) {
    for (const domain of seed.domains) {
      for (const topic of domain.topics) {
        for (const layer of SUB_LAYERS) {
          const idNum = String(seq).padStart(4, '0');
          const code = `${seed.codePrefix}-${idNum}`;
          const title = `${topic}: ${layer.suffix}`;
          const mod: MatrixModule = {
            id: `matrix-${idNum}`,
            code,
            track: seed.track,
            domain: domain.name,
            title,
            frameworkRef: domain.frameworkBase,
            difficulty: layer.difficulty,
            durationMinutes: layer.minutes,
            summary: `${layer.perspective} Applied to ${topic} across ${domain.name}.`,
            attackVector: `Reproduce how unvalidated trust boundaries or misconfigurations in ${topic} allow adversaries to escalate privileges or bypass baseline telemetry.`,
            defenseControl: `Enforce deterministic boundary checks, cryptographic attestation, and continuous alerting for ${topic}.`,
            commandExample: domain.cmd,
            targetHostId: domain.hostId,
            checkQuestion: `When engineering offensive verification or defense controls for "${topic}" (${layer.suffix}), which principle prevents recurring compromise?`,
            checkOptions: [
              `Enforce deterministic boundary checks, least privilege, and continuous telemetry verification for ${topic}`,
              'Rely exclusively on perimeter obscurity and undocumented service endpoints',
              'Disable security telemetry and audits to preserve system throughput',
              'Grant wildcard administrative permissions across all service workloads',
            ],
            correctIndex: 0,
            rationale: `Resilient engineering for ${topic} requires verifiable boundary enforcement and observable telemetry rather than obscurity or broad privileges.`,
          };
          list.push(mod);
          seq += 1;
        }
      }
    }
  }

  cachedModules = list;
  return list;
}

export interface MatrixFilterOptions {
  track: CourseTrack | 'All';
  difficulty: CourseDifficulty | 'All';
  query: string;
  page: number;
  pageSize: number;
}

export function queryMatrixModules(opts: MatrixFilterOptions): {
  items: MatrixModule[];
  totalMatched: number;
  totalCatalogCount: number;
  totalPages: number;
} {
  const all = getAllMatrixModules();
  const q = opts.query.trim().toLowerCase();

  const matched = all.filter((m) => {
    if (opts.track !== 'All' && m.track !== opts.track) return false;
    if (opts.difficulty !== 'All' && m.difficulty !== opts.difficulty) return false;
    if (!q) return true;
    return (
      m.code.toLowerCase().includes(q) ||
      m.title.toLowerCase().includes(q) ||
      m.domain.toLowerCase().includes(q) ||
      m.track.toLowerCase().includes(q) ||
      m.frameworkRef.toLowerCase().includes(q)
    );
  });

  const totalPages = Math.max(1, Math.ceil(matched.length / opts.pageSize));
  const safePage = Math.min(Math.max(1, opts.page), totalPages);
  const start = (safePage - 1) * opts.pageSize;

  return {
    items: matched.slice(start, start + opts.pageSize),
    totalMatched: matched.length,
    totalCatalogCount: all.length,
    totalPages,
  };
}

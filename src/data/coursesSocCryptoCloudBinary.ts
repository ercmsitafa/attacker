import { Course, SkillPath } from '../types/curriculum';

export const SOC_CRYPTO_CLOUD_BINARY_COURSES: Course[] = [
  {
    id: 'soc-siem-incident-response',
    code: 'SEC-305',
    title: 'SOC Operations, SIEM Engineering & Incident Response',
    subtitle:
      'Correlate Sysmon telemetry, author high-signal Sigma rules, hunt ransomware kill chains, and inspect volatile memory with Volatility 3.',
    track: 'Defensive & Blue Team',
    difficulty: 'Intermediate',
    durationHours: 13,
    tools: ['Sysmon', 'Sigma', 'KQL', 'Volatility 3', 'Velociraptor'],
    prerequisites: [
      'Windows process & registry fundamentals',
      'Basic regular expressions and log querying',
    ],
    outcomes: [
      'Instrument endpoints with high-signal Sysmon Event IDs (1, 3, 7, 10, 11, 22)',
      'Write false-positive-resistant Sigma rules covering encoded PowerShell and LSASS credential access',
      'Reconstruct ransomware timelines and detect reflective DLL injection in memory dumps',
    ],
    labId: 'siem-sigma',
    labTitle: 'SIEM Alert Triage & Sigma Rule Console',
    labSummary:
      'Investigate a multi-stage endpoint intrusion across Sysmon & Auth telemetry, distinguish true positives from benign noise, and deploy a zero-false-positive Sigma detection rule.',
    modules: [
      {
        id: 'soc-m1',
        number: '01',
        title: 'Endpoint Telemetry Pipelines & Threat Hunting',
        objective: 'Extract high-fidelity process lineage and memory access events from Sysmon.',
        lessons: [
          {
            id: 'soc-m1-l1',
            title: 'Sysmon Telemetry Architecture & Process Lineage Correlation',
            durationMinutes: 35,
            frameworkRef: 'MITRE ATT&CK TA0002 · TA0006',
            summary:
              'Understand why ParentProcessGuid, GrantedAccess masks on Event ID 10, and Event ID 22 DNS telemetry expose living-off-the-land attackers.',
            architectureOverview: [
              'Native Windows Security Event 4688 records process creation but omits network sockets, driver loads, and cross-process memory reads. Sysmon fills these blind spots using deterministic ProcessGuid correlation across Event ID 1 (ProcessCreate), ID 3 (NetworkConnect), ID 10 (ProcessAccess), and ID 22 (DNSQuery).',
            ],
            attackMechanics: {
              heading: 'Living-off-the-Land & LSASS Access',
              points: [
                'Adversaries spawn obfuscated powershell.exe -EncodedCommand from Office macros or WMI, then invoke MiniDumpWriteDump via rundll32/comsvcs.dll targeting lsass.exe.',
                'Event ID 10 exposes TargetImage: lsass.exe with GrantedAccess masks such as 0x1010 (PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION) or 0x1410.',
              ],
              artifact: {
                title: 'KQL Hunt for Suspicious LSASS Access & Encoded PowerShell',
                language: 'text',
                code: `SecurityEvent
| where EventID == 10 and TargetImage endswith "\\lsass.exe"
| where GrantedAccess in ("0x1010", "0x1410", "0x1fffff")
| where SourceImage !endswith "\\MsMpEng.exe"`,
              },
            },
            defenseCountermeasures: {
              heading: 'Sigma Rule Authoring & Credential Guard',
              points: [
                'Deploy Windows Defender Credential Guard (VBS) to isolate NTLM/Kerberos secrets inside a separate hypervisor container.',
                'Author vendor-agnostic Sigma detections combining Image/CommandLine conditions with explicit benign binary exclusions.',
              ],
              artifact: {
                title: 'Production Sigma Rule for Encoded Stager + LSASS',
                language: 'yaml',
                code: `title: Suspicious Encoded PowerShell and LSASS Read
logsource:
  category: process_creation
  product: windows
detection:
  selection_ps:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains: '-EncodedCommand'
  selection_lsass:
    TargetImage|endswith: '\\lsass.exe'
    GrantedAccess|contains: '0x1010'
  condition: selection_ps or selection_lsass
level: high`,
              },
            },
            knowledgeCheck: {
              question: 'Which Sysmon Event ID captures a non-system process opening a handle to lsass.exe to dump credentials from memory?',
              options: [
                'Sysmon Event ID 10 (ProcessAccess)',
                'Sysmon Event ID 3 (NetworkConnection)',
                'Sysmon Event ID 22 (DNSEvent)',
              ],
              correctIndex: 0,
              explanation:
                'Sysmon Event ID 10 logs OpenProcess handle requests between SourceImage and TargetImage along with the exact GrantedAccess bitmask.',
            },
          },
          {
            id: 'soc-m1-l2',
            title: 'Ransomware Containment & Volatility 3 Memory Forensics',
            durationMinutes: 40,
            frameworkRef: 'NIST SP 800-61r2 · MITRE T1490',
            summary:
              'Halt volume shadow deletion during active incidents and hunt unbacked RWX memory pages in RAM captures.',
            architectureOverview: [
              'Before encrypting user volumes, ransomware families routinely invoke vssadmin.exe delete shadows /all /quiet or wmic shadowcopy delete to destroy local recovery points. Automated EDR containment must sever host network access while preserving volatile RAM before power-off.',
              'During memory forensics with Volatility 3, comparing windows.pslist (walking active EPROCESS doubly-linked lists) against windows.psscan (carving EPROCESS pool tags) uncovers DKOM-hidden rootkit processes, while windows.malfind surfaces PAGE_EXECUTE_READWRITE (RWX) memory regions unbacked by a file on disk.',
            ],
            attackMechanics: {
              heading: 'Inhibiting Recovery & Process Hollowing',
              points: [
                'Process hollowing spawns a legitimate svchost.exe suspended, unmaps its original executable image, and maps malicious PE bytes into RWX virtual memory.',
              ],
              artifact: {
                title: 'Volatility 3 Triage Workflow',
                language: 'bash',
                code: `python3 vol.py -f memory.raw windows.pstree
python3 vol.py -f memory.raw windows.malfind --pid 4120
python3 vol.py -f memory.raw windows.netscan`,
              },
            },
            defenseCountermeasures: {
              heading: 'Automated Host Isolation & Immutable Backups',
              points: [
                'Trigger immediate EDR network containment (blocking all non-management sockets) upon vssadmin shadow deletion telemetry.',
                'Maintain immutable offline/WORM backup snapshots inaccessible via domain credentials.',
              ],
              artifact: {
                title: 'Containment Playbook Decision Gate',
                language: 'yaml',
                code: `playbook: Ransomware_PreEncryption_Containment
trigger: "EventID=1 AND Image=*vssadmin.exe AND CommandLine=*delete shadows*"
actions:
  - isolate_host_network_keep_edr_channel
  - snapshot_volatile_memory_to_forensic_share
  - revoke_active_kerberos_tgt_and_user_sessions`,
              },
            },
            knowledgeCheck: {
              question: 'What does a private PAGE_EXECUTE_READWRITE (RWX) region flagged by Volatility windows.malfind without an associated mapped disk file strongly indicate?',
              options: [
                'In-memory code injection, reflective DLL loading, or process hollowing',
                'Normal pagefile swapping by the Windows kernel',
                'A valid signed Microsoft driver',
              ],
              correctIndex: 0,
              explanation:
                'Legitimate compiled PE sections separate readable, writable, and executable pages backed by disk files; unbacked RWX allocations are a classic indicator of injected shellcode or reflective loaders.',
            },
          },
        ],
      },
    ],
    exam: [
      {
        id: 'soc-q1',
        scenario: 'Sysmon logs rundll32.exe opening lsass.exe with GrantedAccess 0x1010 two minutes after an encoded PowerShell stager.',
        question: 'What MITRE ATT&CK technique is occurring?',
        options: [
          'T1003.001 OS Credential Dumping: LSASS Memory',
          'T1557 ARP Cache Poisoning',
          'T1190 Exploit Public-Facing Application',
          'T1046 Network Service Discovery',
        ],
        correctIndex: 0,
        explanation:
          'Reading virtual memory from lsass.exe via OpenProcess (0x1010) corresponds directly to T1003.001 LSASS Memory dumping.',
        domain: 'Endpoint Detection',
      },
      {
        id: 'soc-q2',
        scenario: 'During incident response, an analyst compares windows.pslist and windows.psscan in Volatility 3.',
        question: 'What does a process appearing in psscan but absent from pslist reveal?',
        options: [
          'A recently exited process or an active rootkit unlinked from the EPROCESS ActiveProcessLinks list',
          'A DNS tunneling beacon',
          'A valid Windows Defender scan',
          'An expired TLS certificate',
        ],
        correctIndex: 0,
        explanation:
          'psscan scans raw physical memory for EPROCESS pool tags regardless of whether the process was unlinked from ActiveProcessLinks.',
        domain: 'Memory Forensics',
      },
      {
        id: 'soc-q3',
        scenario: 'A Sigma rule triggers 1,200 alerts per hour because it matches every invocation of powershell.exe across IT admin scripts.',
        question: 'How should the SOC engineer tune the rule without blinding detection?',
        options: [
          'Disable PowerShell logging entirely.',
          'Scope selection to suspicious flags (-EncodedCommand, -W Hidden, IEX) and exclude verified signed admin scripts by parent/hash.',
          'Increase alert severity to Critical.',
          'Delete the SIEM index.',
        ],
        correctIndex: 1,
        explanation:
          'Tuning Sigma rules relies on correlating high-signal CLI flags/parent anomalies and hash/signer allowlists rather than broad process-name-only triggers.',
        domain: 'SIEM Engineering',
      },
      {
        id: 'soc-q4',
        scenario: 'An endpoint executes "vssadmin.exe delete shadows /all /quiet".',
        question: 'Why must containment prioritize network isolation before shutting down the machine?',
        options: [
          'Shutting down destroys volatile memory (encryption keys, injected payloads) and prevents EDR telemetry extraction.',
          'vssadmin requires network access to reboot.',
          'Powering off deletes the BIOS.',
          'Shadow copies automatically restore on reboot.',
        ],
        correctIndex: 0,
        explanation:
          'Network isolation stops lateral spread and C2 communication while keeping volatile RAM intact for forensic acquisition.',
        domain: 'Incident Response',
      },
      {
        id: 'soc-q5',
        scenario: 'You need to trace every child process spawned by an infected macro even if PIDs wrap around over 48 hours.',
        question: 'Which Sysmon field uniquely identifies a specific process instance?',
        options: [
          'ProcessGuid / ParentProcessGuid',
          'ProcessId (PID) alone',
          'TerminalSessionId',
          'IntegrityLevel',
        ],
        correctIndex: 0,
        explanation:
          'Windows reuses numeric PIDs rapidly; Sysmon assigns a globally unique ProcessGuid to avoid lineage collisions.',
        domain: 'Telemetry Architecture',
      },
    ],
  },
  {
    id: 'applied-cryptography-iam',
    code: 'SEC-310',
    title: 'Applied Cryptography & Zero-Trust Identity',
    subtitle:
      'Audit AEAD cipher modes against nonce reuse and padding oracles, tune Argon2id KDFs, and architect OAuth 2.1 + PKCE & mTLS.',
    track: 'Cryptography & IAM',
    difficulty: 'Advanced',
    durationHours: 12,
    tools: ['OpenSSL', 'libsodium', 'Age', 'SPIFFE/SPIRE', 'OAuth 2.1'],
    prerequisites: [
      'Modular arithmetic & XOR fundamentals',
      'Web authentication & TLS familiarity',
    ],
    outcomes: [
      'Explain why AES-ECB and unauthenticated CBC fail and why AES-GCM nonce reuse is catastrophic',
      'Configure memory-hard Argon2id parameters and constant-time HMAC comparison',
      'Design OAuth 2.1 Authorization Code + PKCE (S256) and SPIFFE mTLS workload identity',
    ],
    labId: 'crypto-auditor',
    labTitle: 'Cryptographic Audit & Cipher Mode Analyzer',
    labSummary:
      'Evaluate a real system cryptographic profile across symmetric encryption, nonce generation, password hashing, and OAuth 2.1 flows to eliminate critical weaknesses.',
    modules: [
      {
        id: 'cry-m1',
        number: '01',
        title: 'Authenticated Encryption, Nonce Reuse & Password KDFs',
        objective: 'Select resilient AEAD primitives and GPU-resistant key derivation parameters.',
        lessons: [
          {
            id: 'cry-m1-l1',
            title: 'AEAD Modes: AES-256-GCM, Nonce Reuse & Padding Oracles',
            durationMinutes: 40,
            frameworkRef: 'NIST SP 800-38D · RFC 8439',
            summary:
              'Contrast ECB pattern leakage and CBC malleability against AEAD, and analyze Joux\'s Forbidden Attack when a GCM nonce repeats.',
            architectureOverview: [
              'Modern cryptography mandates Authenticated Encryption with Associated Data (AEAD) such as AES-256-GCM or ChaCha20-Poly1305. Encryption without authentication allows active attackers to flip ciphertext bits (CBC malleability) or exploit PKCS#7 padding error side-channels to decrypt arbitrary blocks without knowing the key.',
              'However, AES-GCM relies on CTR mode under the hood: encrypting two different messages with the same (Key, Nonce) pair reveals P1 XOR P2 AND leaks the GHASH authentication key H, allowing arbitrary ciphertext forgery.',
            ],
            attackMechanics: {
              heading: 'GCM Nonce Reuse & CBC Padding Oracle',
              points: [
                'C1 XOR C2 = (P1 XOR E(K, N)) XOR (P2 XOR E(K, N)) = P1 XOR P2, completely stripping confidentiality.',
                'Distinguishing 400 Invalid Padding from 200 OK allows byte-by-byte CBC decryption in ~128 queries per byte.',
              ],
              artifact: {
                title: 'Insecure Static Nonce vs Proper AEAD',
                language: 'typescript',
                code: `// CRITICAL FLAW: Static 12-byte zero nonce in AES-GCM!
const badNonce = Buffer.alloc(12, 0);

// SAFE: Fresh CSPRNG 96-bit nonce per encryption (or XChaCha20-Poly1305 192-bit nonce)
const nonce = crypto.randomBytes(12);
const cipher = crypto.createCipheriv('aes-256-gcm', key32Bytes, nonce);`,
              },
            },
            defenseCountermeasures: {
              heading: 'AEAD + XChaCha20-Poly1305 & Argon2id',
              points: [
                'Always generate a fresh random 96-bit nonce per AES-GCM message (or use XChaCha20-Poly1305 with 192-bit nonces when encrypting > 2^32 messages under one key).',
                'Hash passwords exclusively with Argon2id (e.g., 64 MiB memory, 3 iterations, 1 parallelism) and verify MACs with crypto.timingSafeEqual.',
              ],
              artifact: {
                title: 'Constant-Time Verification & Argon2id Config',
                language: 'typescript',
                code: `// Constant-time HMAC verification prevents byte-by-byte timing leaks
const valid = crypto.timingSafeEqual(
  Buffer.from(expectedMac, 'hex'),
  Buffer.from(receivedMac, 'hex')
);`,
              },
            },
            knowledgeCheck: {
              question: 'What happens if an application reuses the same 96-bit nonce twice with the same AES-256-GCM key?',
              options: [
                'Both confidentiality (via XOR of plaintexts) and integrity (via GHASH authentication key recovery) are catastrophically broken.',
                'Only the first 16 bytes are weakened; the tag remains secure.',
                'AES-GCM automatically rekeys itself.',
              ],
              correctIndex: 0,
              explanation:
                'Reusing a GCM nonce cancels the CTR keystream via XOR and turns the GHASH tag polynomial into a solvable equation for the authentication key H.',
            },
          },
          {
            id: 'cry-m1-l2',
            title: 'OAuth 2.1, PKCE (S256) & Zero-Trust mTLS Architecture',
            durationMinutes: 35,
            frameworkRef: 'RFC 7636 · OAuth 2.1 · SPIFFE',
            summary:
              'Eliminate bearer token interception in browser SPAs/mobile apps and enforce cryptographic workload identity with short-lived mTLS SVIDs.',
            architectureOverview: [
              'Legacy OAuth Implicit flow returned access tokens directly in URL hash fragments (#access_token=...), exposing credentials to browser history, referrer headers, and XSS. OAuth 2.1 removes Implicit and mandates Authorization Code + Proof Key for Code Exchange (PKCE) with S256.',
              'Between internal microservices, static API keys cannot verify workload identity across ephemeral containers. Mutual TLS (mTLS) with SPIFFE X.509 SVIDs rotates short-lived workload certificates automatically every few hours.',
            ],
            attackMechanics: {
              heading: 'Authorization Code Interception Without PKCE',
              points: [
                'A malicious mobile app registering a conflicting custom URI scheme intercepts the authorization code callback and exchanges it at /token without proof of possession.',
              ],
              artifact: {
                title: 'PKCE S256 Challenge Computation',
                language: 'typescript',
                code: `// Client generates 32-byte random code_verifier
// code_challenge = BASE64URL(SHA256(code_verifier))
// Sent on /authorize with code_challenge_method=S256`,
              },
            },
            defenseCountermeasures: {
              heading: 'Strict S256 PKCE + Short-Lived mTLS SVIDs',
              points: [
                'Enforce PKCE code_challenge_method=S256 on all public and confidential OAuth 2.1 clients; reject "plain".',
                'Verify SPIFFE ID SAN URIs (spiffe://prod.corp/ns/payments/sa/ledger) inside service mesh mTLS policies.',
              ],
              artifact: {
                title: 'Envoy/Istio mTLS PeerAuthentication Policy',
                language: 'yaml',
                code: `apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: strict-mtls-mesh
spec:
  mtls:
    mode: STRICT`,
              },
            },
            knowledgeCheck: {
              question: 'Why must OAuth 2.1 PKCE use code_challenge_method=S256 rather than "plain"?',
              options: [
                'With S256, an attacker observing the initial /authorize request cannot deduce the raw code_verifier needed at the /token endpoint.',
                'Plain mode does not support HTTPS.',
                'S256 encrypts the user password.',
              ],
              correctIndex: 0,
              explanation:
                'S256 sends only the one-way SHA-256 digest during authorization, proving possession of the preimage verifier only at the back-channel token exchange.',
            },
          },
        ],
      },
    ],
    exam: [
      {
        id: 'cry-q1',
        scenario: 'An engineering team encrypts 1KB medical records with AES-128-ECB because they want deterministic database lookups.',
        question: 'What immediate cryptographic flaw is introduced?',
        options: [
          'Identical 16-byte plaintext blocks produce identical ciphertext blocks, leaking structural patterns and record equality.',
          'ECB is slower than RSA-4096.',
          'ECB requires a 256-bit nonce.',
          'ECB fails when keys are rotated annually.',
        ],
        correctIndex: 0,
        explanation:
          'ECB applies the block cipher independently per block without an IV/nonce, preserving visual and structural patterns across identical blocks.',
        domain: 'Block Cipher Modes',
      },
      {
        id: 'cry-q2',
        scenario: 'A Go microservice increments a 32-bit counter nonce inside AES-256-GCM across container restarts without persisting state.',
        question: 'What happens after a container restarts and reuses counter=1 with the same key?',
        options: [
          'Attackers can XOR ciphertexts to recover plaintexts and forge valid GCM authentication tags.',
          'The Go runtime throws a panic automatically.',
          'GCM falls back safely to CBC.',
          'Only metadata headers are exposed.',
        ],
        correctIndex: 0,
        explanation:
          'Resetting a deterministic counter without rotating the key repeats (key, nonce) pairs, causing total failure of GCM confidentiality and integrity.',
        domain: 'AEAD & Nonce Management',
      },
      {
        id: 'cry-q3',
        scenario: 'You are selecting a password hashing algorithm for a high-value authentication service.',
        question: 'Which configuration provides strong resistance against custom ASIC and GPU cracking clusters?',
        options: [
          'Argon2id with 64 MiB memory cost, t=3 iterations, and unique 16-byte random salt per user',
          'SHA-256 with a global static pepper',
          'MD5 iterated 1,000 times',
          'AES-256-CBC encryption of passwords',
        ],
        correctIndex: 0,
        explanation:
          'Argon2id is memory-hard and hybrid side-channel resistant, making parallel GPU/ASIC brute-force cost-prohibitive.',
        domain: 'Key Derivation',
      },
      {
        id: 'cry-q4',
        scenario: 'A single-page web application currently uses OAuth 2.0 Implicit Flow (response_type=token).',
        question: 'Why does OAuth 2.1 deprecate this flow and what replaces it?',
        options: [
          'Implicit leaks bearer tokens in URL fragments and browser history; replace with Authorization Code + PKCE (S256).',
          'Implicit is incompatible with JSON; replace with SAML 1.0.',
          'Implicit cannot carry scopes; replace with Basic Auth.',
          'Implicit expires tokens in 1 second.',
        ],
        correctIndex: 0,
        explanation:
          'Authorization Code + PKCE keeps tokens off front-channel URLs and binds the code exchange to a cryptographic SHA-256 verifier.',
        domain: 'Identity & OAuth 2.1',
      },
      {
        id: 'cry-q5',
        scenario: 'A webhook verifier checks HMAC signatures using `if (computedHex === headerHex)`.',
        question: 'What side-channel vulnerability does string equality introduce and how is it fixed?',
        options: [
          'Early-exit timing side-channel; replace with constant-time comparison (crypto.timingSafeEqual).',
          'SQL injection; use prepared statements.',
          'Nonce reuse; use XChaCha20.',
          'CORS misconfiguration.',
        ],
        correctIndex: 0,
        explanation:
          'Standard string equality returns false at the first mismatched byte, leaking signature bytes via response latency.',
        domain: 'Side-Channel Defenses',
      },
    ],
  },
  {
    id: 'cloud-kubernetes-hardening',
    code: 'SEC-320',
    title: 'Cloud Security & Kubernetes Hardening',
    subtitle:
      'Audit AWS IAM privilege escalation paths, prevent Linux container escapes, and enforce Kubernetes Restricted Pod Security & SLSA provenance.',
    track: 'Cloud & DevSecOps',
    difficulty: 'Advanced',
    durationHours: 14,
    coverImage: '/src/assets/images/course_cloud_kernel_1796975534081.jpg',
    tools: ['AWS IAM', 'Kubernetes', 'Trivy', 'Kyverno', 'Cosign', 'Falco'],
    prerequisites: [
      'Docker containers & Linux process isolation basics',
      'YAML manifests & cloud IAM JSON syntax',
    ],
    outcomes: [
      'Eliminate AWS IAM privilege escalation chains involving iam:PassRole and Resource wildcards',
      'Prevent container escapes by dropping Linux capabilities, disabling privileged mode, and enforcing readOnlyRootFilesystem',
      'Enforce Kubernetes NetworkPolicies and cryptographic image signing with Sigstore Cosign',
    ],
    labId: 'cloud-iam-k8s',
    labTitle: 'Cloud IAM & Kubernetes Manifest Hardener',
    labSummary:
      'Audit flawed AWS IAM JSON policies and Kubernetes Deployment YAML specs to remediate iam:PassRole escalation and privileged container escapes.',
    modules: [
      {
        id: 'cld-m1',
        number: '01',
        title: 'IAM Escalation & Container Escape Mechanics',
        objective: 'Identify toxic IAM permission combinations and Linux namespace breakout primitives.',
        lessons: [
          {
            id: 'cld-m1-l1',
            title: 'AWS IAM Privilege Escalation & Trust Boundary Enforcement',
            durationMinutes: 35,
            frameworkRef: 'MITRE ATT&CK T1078.004 · CIS AWS',
            summary:
              'Trace how iam:PassRole + lambda:CreateFunction or ec2:RunInstances silently promotes a low-privilege developer into an account administrator.',
            architectureOverview: [
              'AWS IAM evaluates explicit Deny -> SCPs -> Permissions Boundaries -> Identity/Resource policies. Even when a user lacks iam:AttachUserPolicy, holding iam:PassRole on Resource: "*" alongside lambda:CreateFunction + lambda:InvokeFunction lets them attach an existing AdministratorAccess role to a new function and extract admin STS credentials.',
            ],
            attackMechanics: {
              heading: 'PassRole Lateral Role Hijack',
              points: [
                'Attacker enumerates high-privilege IAM roles via iam:ListRoles, creates a Lambda function referencing AdminRole via PassRole, and invokes it to dump STS tokens.',
              ],
              artifact: {
                title: 'Vulnerable Over-Permissive IAM Statement',
                language: 'json',
                code: `{
  "Effect": "Allow",
  "Action": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
  "Resource": "*"
}`,
              },
            },
            defenseCountermeasures: {
              heading: 'Resource Scoping & iam:PassedToService Conditions',
              points: [
                'Restrict iam:PassRole Resource strictly to named least-privilege role ARNs and enforce Condition StringEquals "iam:PassedToService": "lambda.amazonaws.com".',
                'Attach IAM Permissions Boundaries capping the maximum effective permissions of any newly created role.',
              ],
              artifact: {
                title: 'Hardened Least-Privilege IAM Policy',
                language: 'json',
                code: `{
  "Effect": "Allow",
  "Action": "iam:PassRole",
  "Resource": "arn:aws:iam::123456789012:role/app-worker-readonly",
  "Condition": {
    "StringEquals": { "iam:PassedToService": "lambda.amazonaws.com" }
  }
}`,
              },
            },
            knowledgeCheck: {
              question: 'Why is granting `iam:PassRole` on `Resource: "*"` hazardous even without `iam:CreateUser`?',
              options: [
                'It lets the principal attach any existing high-privilege service role (like an Admin EC2/Lambda role) to compute workloads they control.',
                'It disables CloudTrail logging globally.',
                'It exposes the AWS root password.',
              ],
              correctIndex: 0,
              explanation:
                'Any compute creation permission combined with unrestricted iam:PassRole allows inheriting the privileges of the passed role.',
            },
          },
          {
            id: 'cld-m1-l2',
            title: 'Kubernetes Pod Security Standards, Capabilities & Supply Chain Signing',
            durationMinutes: 40,
            frameworkRef: 'NSA/CISA K8s Hardening · SLSA v1.0',
            summary:
              'Neutralize hostPath/privileged container breakouts, enforce default-deny NetworkPolicies, and verify container digests via Cosign.',
            architectureOverview: [
              'Containers share the host Linux kernel; isolation relies on namespaces, cgroups, seccomp, and capability bounds. Running a Pod with privileged: true grants full root capabilities including CAP_SYS_ADMIN, letting an attacker mount the host block device (/dev/sda1) or abuse release_agent cgroups to execute commands directly on the Kubernetes worker node.',
            ],
            attackMechanics: {
              heading: 'Privileged Pod Host Breakout',
              points: [
                'Inside a privileged pod, `mount /dev/nvme0n1p1 /mnt/host` exposes kubelet certificates, etcd secrets, and node SSH keys.',
              ],
              artifact: {
                title: 'Insecure Kubernetes SecurityContext',
                language: 'yaml',
                code: `securityContext:
  privileged: true
  runAsUser: 0
  readOnlyRootFilesystem: false`,
              },
            },
            defenseCountermeasures: {
              heading: 'Restricted Pod Security + Drop ALL Capabilities + Cosign',
              points: [
                'Enforce Kubernetes Pod Security Admission `restricted` profile: `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities: { drop: ["ALL"] }`, and `seccompProfile: RuntimeDefault`.',
                'Sign release images in CI via OIDC keyless Sigstore Cosign and block unsigned/mutable `:latest` tags using Kyverno admission policies.',
              ],
              artifact: {
                title: 'Hardened Kubernetes Pod SecurityContext',
                language: 'yaml',
                code: `securityContext:
  runAsNonRoot: true
  runAsUser: 10001
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  seccompProfile:
    type: RuntimeDefault
  capabilities:
    drop: ["ALL"]`,
              },
            },
            knowledgeCheck: {
              question: 'Which Kubernetes securityContext configuration strictly prevents adding new privileges via setuid binaries and strips default Linux capabilities?',
              options: [
                'allowPrivilegeEscalation: false combined with capabilities.drop: ["ALL"]',
                'hostNetwork: true combined with runAsUser: 1000',
                'imagePullPolicy: Always',
              ],
              correctIndex: 0,
              explanation:
                'Setting allowPrivilegeEscalation: false sets the kernel PR_SET_NO_NEW_PRIVS bit, and dropping ALL removes residual capabilities like CAP_NET_RAW.',
            },
          },
        ],
      },
    ],
    exam: [
      {
        id: 'cld-q1',
        scenario: 'A CI runner IAM role has Action: ["iam:PassRole", "ec2:RunInstances"] on Resource: "*".',
        question: 'How can an attacker with access to this CI runner escalate to full AWS Administrator?',
        options: [
          'Launch an EC2 instance passing an existing Admin Instance Profile, then query IMDS for its temporary admin STS credentials.',
          'Modify S3 bucket lifecycle rules.',
          'Brute-force IAM access keys.',
          'Re-route VPC flow logs.',
        ],
        correctIndex: 0,
        explanation:
          'Passing an admin IAM role to a newly launched EC2 instance grants code running on that EC2 instance full admin STS tokens.',
        domain: 'Cloud IAM',
      },
      {
        id: 'cld-q2',
        scenario: 'A Kubernetes Deployment specifies `privileged: true` so an agent can inspect metrics.',
        question: 'What is the primary kernel-level risk of `privileged: true`?',
        options: [
          'The container receives all Linux capabilities (including CAP_SYS_ADMIN) and host device access, enabling trivial escape to the worker node.',
          'The pod cannot resolve CoreDNS.',
          'The pod is restricted to 64MB RAM.',
          'TLS certificates expire immediately.',
        ],
        correctIndex: 0,
        explanation:
          'Privileged containers bypass seccomp, AppArmor, and device cgroups, giving root inside the container near-total control over the host kernel.',
        domain: 'Container Security',
      },
      {
        id: 'cld-q3',
        scenario: 'In a multi-tenant Kubernetes cluster, no NetworkPolicies exist in the `payments` namespace.',
        question: 'What is the default Kubernetes pod-to-pod traffic behavior?',
        options: [
          'All pods across all namespaces can communicate freely with pods in `payments` until a NetworkPolicy selects them.',
          'All cross-namespace traffic is denied by default.',
          'Only port 443 is permitted.',
          'Traffic is encrypted automatically by kube-proxy.',
        ],
        correctIndex: 0,
        explanation:
          'Kubernetes networking is flat allow-all by default until a default-deny ingress/egress NetworkPolicy is applied.',
        domain: 'Kubernetes Segmentation',
      },
      {
        id: 'cld-q4',
        scenario: 'A deployment references `registry.corp/api:v1.4` by mutable tag without digest or cryptographic verification.',
        question: 'Which control guarantees the exact container bits built in CI run in production?',
        options: [
          'Pinning immutable SHA-256 digests and verifying Sigstore Cosign provenance signatures in an admission controller.',
          'Setting restartPolicy: Always.',
          'Using Alpine Linux base images.',
          'Enabling HorizontalPodAutoscaler.',
        ],
        correctIndex: 0,
        explanation:
          'Tags are mutable pointers; verifying Cosign signatures against immutable sha256 digests at admission time prevents supply-chain image substitution.',
        domain: 'Supply Chain Security',
      },
      {
        id: 'cld-q5',
        scenario: 'A production Kubernetes microservice runs a web API inside a Linux container.',
        question: 'Why should `readOnlyRootFilesystem: true` be enabled on production microservices?',
        options: [
          'It prevents attackers who exploit an RCE from dropping tools, modifying scripts, or overwriting binaries inside the container filesystem.',
          'It speeds up DNS lookups.',
          'It prevents SQL injection in PostgreSQL.',
          'It automatically creates persistent volumes.',
        ],
        correctIndex: 0,
        explanation:
          'An immutable root filesystem restricts runtime writes to explicitly mounted ephemeral emptyDir volumes (e.g., /tmp with noexec).',
        domain: 'Runtime Hardening',
      },
    ],
  },
  {
    id: 'reverse-engineering-binary',
    code: 'SEC-330',
    title: 'Reverse Engineering, Malware Analysis & Binary Exploitation',
    subtitle:
      'Trace x86-64 System V calling conventions, defeat XOR/API obfuscation, analyze stack corruption & ROP chains, and engineer precision YARA rules.',
    track: 'Malware & Binary',
    difficulty: 'Expert',
    durationHours: 15,
    tools: ['Ghidra', 'radare2', 'GDB/pwndbg', 'YARA', 'objdump'],
    prerequisites: [
      'C pointers, stack frames & hexadecimal arithmetic',
      'Linux ELF / Windows PE structural awareness',
    ],
    outcomes: [
      'Read x86-64 disassembly (RDI/RSI/RDX arguments, RBP stack offsets, XOR decryption loops)',
      'Trace stack buffer overflows, Stack Canaries, ASLR/NX mitigations, and Return-Oriented Programming',
      'Write robust YARA signatures matching byte opcodes and obfuscated IOCs without false positives',
    ],
    labId: 'binary-yara',
    labTitle: 'x86-64 Disassembly & YARA Signature Workbench',
    labSummary:
      'Analyze an annotated x86-64 XOR decoder loop, recover the obfuscated C2 domain from hex bytes, and author a valid YARA signature rule.',
    modules: [
      {
        id: 'bin-m1',
        number: '01',
        title: 'x86-64 Reverse Engineering, Memory Mitigations & YARA',
        objective: 'Deconstruct calling conventions, XOR string decoders, and compiler exploit mitigations.',
        lessons: [
          {
            id: 'bin-m1-l1',
            title: 'x86-64 Calling Conventions, Stack Frames & String Deobfuscation',
            durationMinutes: 45,
            frameworkRef: 'System V AMD64 ABI · MITRE T1027',
            summary:
              'Trace register arguments, local stack buffers, and single-byte XOR decryption routines inside stripped ELF/PE binaries.',
            architectureOverview: [
              'Under the System V AMD64 ABI (Linux), the first six integer/pointer arguments pass through RDI, RSI, RDX, RCX, R8, and R9, with return values in RAX (Windows x64 uses RCX, RDX, R8, R9). Malware authors frequently hide C2 URLs from `strings` using inline single-byte XOR loops prior to socket initialization.',
            ],
            attackMechanics: {
              heading: 'Inline XOR String Decoder Loop',
              points: [
                'A tight loop loads each byte from `.rodata`, applies `xor al, 0x5a`, and writes the decoded ASCII C2 hostname onto a stack buffer.',
                'Anti-analysis checks invoke `ptrace(PTRACE_TRACEME)` or `IsDebuggerPresent()` to alter control flow when attached.',
              ],
              artifact: {
                title: 'x86-64 Disassembly of XOR Decoder Loop',
                language: 'asm',
                code: `0x401180: xor    ecx, ecx              ; i = 0
0x401182: cmp    rcx, 0x12             ; len == 18 bytes
0x401186: jae    0x40119a
0x401188: movzx  eax, byte [rsi+rcx]   ; load obfuscated byte
0x40118c: xor    eax, 0x5a             ; XOR key = 0x5A
0x40118f: mov    byte [rdi+rcx], al    ; store decoded char
0x401192: inc    rcx
0x401195: jmp    0x401182`,
              },
            },
            defenseCountermeasures: {
              heading: 'YARA Signature Engineering (Bytes + XOR Modifier)',
              points: [
                'Combine PE/ELF magic header guards (`uint16(0) == 0x5a4d`) with YARA `xor` string modifiers or exact opcode hex patterns so signatures survive simple string packing.',
              ],
              artifact: {
                title: 'Precision YARA Rule with Magic & XOR Modifier',
                language: 'text',
                code: `rule Redline_Stealer_XOR_Stager {
  meta:
    author = "Threat Research"
    severity = "critical"
  strings:
    $c2 = "c2.redline-ops.net" xor(0x01-0xff)
    $decoder = { 0f b6 04 0e 83 f0 5a 88 04 0f }
  condition:
    uint16(0) == 0x5a4d and ($c2 or $decoder)
}`,
              },
            },
            knowledgeCheck: {
              question: 'In System V AMD64 (Linux x86-64), which registers carry the first three function arguments?',
              options: [
                'RDI, RSI, RDX',
                'EAX, EBX, ECX',
                'RSP, RBP, RIP',
              ],
              correctIndex: 0,
              explanation:
                'System V AMD64 passes the first three pointer/integer arguments in RDI, RSI, and RDX (followed by RCX, R8, R9).',
            },
          },
          {
            id: 'bin-m1-l2',
            title: 'Stack Buffer Overflows, Canaries, NX & ROP Chains',
            durationMinutes: 45,
            frameworkRef: 'CWE-121 · Compiler Mitigations',
            summary:
              'Understand saved RIP overwrite mechanics and how Stack Canaries, ASLR, PIE, and NX/DEP force attackers into info-leaks and ROP.',
            architectureOverview: [
              'When an unbounded copy (`strcpy`, `gets`) writes past a stack buffer, it overwrites the saved base pointer (RBP) and saved instruction pointer (RIP). When the function executes `ret`, control hijacks to the attacker\'s address.',
              'Modern toolchains compile with Stack Canaries (`-fstack-protector-strong`), Non-Executable Stack (`NX/DEP`), and Position-Independent Executables (`-fPIE -pie`) paired with kernel ASLR.',
            ],
            attackMechanics: {
              heading: 'Return-Oriented Programming (ROP) Bypassing NX',
              points: [
                'Because NX marks stack pages non-executable, shellcode placed on the stack triggers SIGSEGV.',
                'Instead, attackers chain existing executable `pop rdi; ret` gadgets ending in `ret` inside libc or the main binary to invoke `system("/bin/sh")` or `mprotect`.',
              ],
              artifact: {
                title: 'Checking Binary Exploit Mitigations (checksec)',
                language: 'bash',
                code: `$ checksec --file=./daemon
RELRO:    Full RELRO
Stack:    Canary found
NX:       NX enabled
PIE:      PIE enabled`,
              },
            },
            defenseCountermeasures: {
              heading: 'Full RELRO + Stack Clash + Memory-Safe Boundaries',
              points: [
                'Compile C/C++ services with `-fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie -Wl,-z,relro,-z,now` (Full RELRO locks the Global Offset Table read-only before main executes).',
                'Adopt Control-Flow Integrity (Intel CET Shadow Stack / `-fcf-protection=full`) and migrate parser boundaries to Rust or memory-safe abstractions.',
              ],
              artifact: {
                title: 'Hardened GCC/Clang Build Flags',
                language: 'bash',
                code: `gcc -O2 -Wall -fstack-protector-strong -D_FORTIFY_SOURCE=2 \\
  -fPIE -pie -Wl,-z,relro,-z,now -fcf-protection=full service.c -o service`,
              },
            },
            knowledgeCheck: {
              question: 'Why does Full RELRO (`-Wl,-z,relro,-z,now`) prevent GOT overwrite attacks?',
              options: [
                'It resolves all dynamic symbols at startup and marks the Global Offset Table read-only before program code runs.',
                'It randomizes the stack canary every loop iteration.',
                'It disables ASLR.',
              ],
              correctIndex: 0,
              explanation:
                'Full RELRO performs eager binding at load time and remaps .got/.got.plt read-only, preventing attackers with an arbitrary write primitive from hijacking library function pointers.',
            },
          },
        ],
      },
    ],
    exam: [
      {
        id: 'bin-q1',
        scenario: 'While analyzing a stripped x86-64 Linux ELF in Ghidra, `sub_401200` receives values in RDI, RSI, and RDX before calling `connect`.',
        question: 'What do RDI, RSI, and RDX represent?',
        options: [
          'The first three arguments passed to `sub_401200` per the System V AMD64 ABI',
          'Return address, stack pointer, and base pointer',
          'Floating point SIMD lanes',
          'Kernel syscall numbers',
        ],
        correctIndex: 0,
        explanation:
          'System V AMD64 passes the first three integer/pointer arguments in RDI, RSI, and RDX.',
        domain: 'x86-64 Disassembly',
      },
      {
        id: 'bin-q2',
        scenario: 'A binary uses a single-byte XOR loop (`xor eax, 0x5a`) over an 18-byte array to hide its C2 hostname.',
        question: 'Which YARA feature detects that obfuscated hostname directly without unpacking the binary first?',
        options: [
          'The `xor` string modifier (`$c2 = "host" xor`) or matching the decoder instruction byte sequence',
          'Increasing file size limit',
          'Disabling uint16 header checks',
          'Using fullword ascii only',
        ],
        correctIndex: 0,
        explanation:
          'YARA natively supports single-byte XOR string matching via the `xor` modifier alongside hex opcode patterns.',
        domain: 'Malware Signatures',
      },
      {
        id: 'bin-q3',
        scenario: 'An ELF binary has NX enabled, Stack Canary disabled, and PIE disabled.',
        question: 'Why can an attacker still achieve code execution via buffer overflow despite NX preventing stack shellcode?',
        options: [
          'Using a Return-Oriented Programming (ROP) chain built from fixed-address executable gadgets in the non-PIE binary.',
          'Executing instructions directly inside `.bss`.',
          'Brute-forcing the stack canary.',
          'Overwriting the ELF magic header.',
        ],
        correctIndex: 0,
        explanation:
          'With NX blocking stack execution and no PIE randomizing code addresses, ROP chains reuse known executable gadgets to call libc functions like system() or mprotect().',
        domain: 'Binary Exploitation',
      },
      {
        id: 'bin-q4',
        scenario: 'A penetration tester finds an arbitrary 8-byte write primitive in a binary compiled with Partial RELRO.',
        question: 'What target is typically overwritten to redirect the next library call, and what flag blocks it?',
        options: [
          'The `.got.plt` entry; blocked by Full RELRO (`-Wl,-z,relro,-z,now`).',
          'The `.rodata` section; blocked by `-O0`.',
          'The CPU MSR; blocked by ASLR.',
          'The stack canary; blocked by NX.',
        ],
        correctIndex: 0,
        explanation:
          'Partial RELRO leaves .got.plt writable for lazy binding; Full RELRO resolves symbols eagerly and maps the GOT read-only.',
        domain: 'Exploit Mitigations',
      },
      {
        id: 'bin-q5',
        scenario: 'You are reviewing a YARA rule designed to hunt Windows PE malware droppers.',
        question: 'Why does a YARA rule commonly begin its condition with `uint16(0) == 0x5a4d`?',
        options: [
          'It restricts evaluation to Windows PE executables ("MZ" header little-endian), reducing false positives and scan latency.',
          'It checks if the file is a ZIP archive.',
          'It verifies the binary is 64-bit ELF.',
          'It decrypts RC4 payloads.',
        ],
        correctIndex: 0,
        explanation:
          '0x5A4D is the little-endian representation of the "MZ" DOS/PE magic bytes at offset 0.',
        domain: 'YARA Engineering',
      },
    ],
  },
];

export const SKILL_PATHS: SkillPath[] = [
  {
    id: 'path-red-team',
    title: 'Offensive Security & Penetration Testing',
    role: 'Red Team Operator / AppSec Pentester',
    description:
      'Master active network reconnaissance, web exploitation ASTs, and binary reverse engineering to uncover deep architectural vulnerabilities.',
    estimatedHours: 45.5,
    courseIds: [
      'network-exploitation-forensics',
      'web-app-pentesting',
      'reverse-engineering-binary',
    ],
    focusAreas: ['TCP/IP & Kerberos', 'OWASP & JWT', 'x86-64 & ROP'],
  },
  {
    id: 'path-blue-team',
    title: 'SOC Engineering & Incident Response',
    role: 'Detection Engineer / DFIR Analyst',
    description:
      'Build high-signal SIEM detection pipelines, dissect attacker packets and memory dumps, and orchestrate rapid ransomware containment.',
    estimatedHours: 41.5,
    courseIds: [
      'soc-siem-incident-response',
      'network-exploitation-forensics',
      'cloud-kubernetes-hardening',
    ],
    focusAreas: ['Sysmon & Sigma', 'PCAP Hunting', 'Cloud Forensics'],
  },
  {
    id: 'path-security-architect',
    title: 'Cloud, AppSec & Zero-Trust Architecture',
    role: 'Principal Security Architect',
    description:
      'Design defense-in-depth platforms spanning AEAD cryptography, OAuth 2.1 PKCE, hardened Kubernetes workloads, and secure API gateways.',
    estimatedHours: 42,
    courseIds: [
      'applied-cryptography-iam',
      'cloud-kubernetes-hardening',
      'web-app-pentesting',
    ],
    focusAreas: ['AEAD & PKCE', 'IAM & K8s PSS', 'Secure APIs'],
  },
];

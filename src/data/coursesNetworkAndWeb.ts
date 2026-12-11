import { Course } from '../types/curriculum';

export const NETWORK_AND_WEB_COURSES: Course[] = [
  {
    id: 'network-exploitation-forensics',
    code: 'SEC-301',
    title: 'Network Exploitation & Packet Forensics',
    subtitle:
      'Analyze raw TCP/IP state machines, detect covert C2 tunnels in PCAP captures, and engineer stateful ingress/egress defenses.',
    track: 'Offensive & Network',
    difficulty: 'Advanced',
    durationHours: 14.5,
    coverImage: '/src/assets/images/course_network_forensics_1796975533487.jpg',
    tools: ['Wireshark', 'tshark', 'Nmap', 'Scapy', 'nftables', 'Suricata'],
    prerequisites: [
      'IPv4/IPv6 subnetting and CIDR routing',
      'Basic Linux shell & socket fundamentals',
    ],
    outcomes: [
      'Dissect TCP state transitions, SYN floods, and RST injection at the packet byte level',
      'Hunt DNS tunneling and JA3/JA4 TLS C2 beacons using Shannon entropy and BPF filters',
      'Neutralize Layer 2 ARP poisoning, 802.1Q VLAN hopping, and Kerberos lateral movement',
    ],
    labId: 'pcap-hunter',
    labTitle: 'PCAP & Firewall Rule Hunter Lab',
    labSummary:
      'Filter live packet captures with BPF syntax to isolate a stealth SYN scan, high-entropy DNS exfiltration, and ARP spoofing, then write an ingress mitigation rule.',
    modules: [
      {
        id: 'net-m1',
        number: '01',
        title: 'TCP/IP Internals & Active Reconnaissance',
        objective: 'Decode raw handshake anomalies, half-open scanning, and stateless firewall evasion.',
        lessons: [
          {
            id: 'net-m1-l1',
            title: 'Three-Way Handshake Anomalies, SYN Scans & Sequence Prediction',
            durationMinutes: 35,
            frameworkRef: 'RFC 9293 · MITRE ATT&CK T1046',
            summary:
              'Understand how half-open SYN probing, TCP ISN entropy, and SYN-cookie state tables behave under reconnaissance and flood stress.',
            architectureOverview: [
              'Every TCP connection transitions through CLOSED -> SYN_SENT -> SYN_RECEIVED -> ESTABLISHED inside the kernel socket table (net.ipv4.tcp_max_syn_backlog). When an attacker transmits a bare SYN packet and responds to the target SYN-ACK with an immediate RST instead of completing the ACK, user-space daemons often never log the connection attempt.',
              'Modern kernels protect the listen backlog using cryptographic SYN cookies (SHA/SipHash over 4-tuple + MSS + timestamp), encoding state directly inside the 32-bit Initial Sequence Number (ISN) so unacknowledged half-open entries consume zero RAM.',
            ],
            attackMechanics: {
              heading: 'Stealth SYN Scan & Window Probing',
              points: [
                'Crafted SYN packets with minimal TCP options and fixed Window Size (e.g., WIN=1024) map listening ports without completing the 3-way handshake.',
                'ACK scans (-sA) set only the ACK bit to distinguish stateful packet filters (dropped/filtered) from stateless routers (unfiltered RST returned).',
                'Fragmented IP headers (--mtu 8) split the 20-byte TCP header across two IP datagrams to bypass naive DPI inspection.',
              ],
              artifact: {
                title: 'Stealth Scan & tshark Dissection',
                language: 'bash',
                code: `# Half-open SYN probe with decoy source and custom TCP window
nmap -sS -Pn -T2 -D 198.51.100.12,ME -p 22,80,443,3389 10.20.1.50

# Hunt anomalous SYNs carrying small fixed windows in PCAP
tshark -r capture.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.window_size<=1024"`,
              },
            },
            defenseCountermeasures: {
              heading: 'Stateful SYN Cookies & Rate-Limited Ingress',
              points: [
                'Enable kernel SYN cookies (net.ipv4.tcp_syncookies = 1) and drop invalid TCP flag combinations (SYN+FIN, Xmas null flags) in nftables prerouting.',
                'Configure conntrack state matching so unsolicited ACK/RST packets outside ESTABLISHED/RELATED states are dropped silently without leaking topology.',
              ],
              artifact: {
                title: 'Hardened Kernel & nftables Ingress Policy',
                language: 'bash',
                code: `sysctl -w net.ipv4.tcp_syncookies=1
nft add rule inet filter input ct state invalid drop
nft add rule inet filter input tcp flags "& (fin|syn) == (fin|syn)" drop
nft add rule inet filter input ip saddr 198.51.100.77 drop`,
              },
            },
            knowledgeCheck: {
              question:
                'Why does an Nmap ACK scan (-sA) classify a port as "unfiltered" rather than "open" or "closed"?',
              options: [
                'The target responds with RST for both open and closed ports when receiving an unsolicited ACK, proving packets reach the host without stateful blocking.',
                'The target completes a full 3-way handshake and returns the application banner.',
                'ICMP Type 3 Code 13 is returned by the kernel socket layer.',
              ],
              correctIndex: 0,
              explanation:
                'Per RFC 9293, an unsolicited ACK to an unconnected socket triggers an RST regardless of whether the port is listening, revealing only whether a stateful firewall dropped the probe.',
            },
          },
          {
            id: 'net-m1-l2',
            title: 'Layer 2 Attacks: ARP Poisoning & 802.1Q VLAN Hopping',
            durationMinutes: 30,
            frameworkRef: 'RFC 826 · MITRE ATT&CK T1557.002',
            summary:
              'Trace how unauthenticated ARP replies hijack default gateways and how double-tagged 802.1Q frames traverse native VLAN trunks.',
            architectureOverview: [
              'ARP operates statelessly at Layer 2: hosts accept unsolicited ARP Reply frames and overwrite their ARP neighbor cache even when no ARP Request was sent. On switched segments without Dynamic ARP Inspection (DAI), an attacker impersonates both the gateway and victim MACs to intercept cleartext or downgrade TLS sessions.',
              'In misconfigured trunk ports where the native VLAN matches the access user VLAN, double-encapsulated 802.1Q tags trick the first switch into stripping the outer tag and forwarding the inner tag across restricted VLANs.',
            ],
            attackMechanics: {
              heading: 'Gratuitous ARP Spoofing & Double Tagging',
              points: [
                'Attacker emits periodic gratuitous ARP replies binding gateway IP 10.20.1.1 to attacker MAC de:ad:be:ef:13:37.',
                'IP forwarding on the attacker host silently relays victim packets to the true gateway while capturing credentials.',
              ],
              artifact: {
                title: 'Scapy ARP Poisoning Frame Structure',
                language: 'python',
                code: `from scapy.all import Ether, ARP, sendp
# Spoof gateway MAC in victim cache (op=2 is ARP is-at reply)
pkt = Ether(dst="aa:bb:cc:11:22:33") / ARP(
    op=2, psrc="10.20.1.1", pdst="10.20.4.19", hwsrc="de:ad:be:ef:13:37"
)
sendp(pkt, iface="eth0", loop=1, inter=2)`,
              },
            },
            defenseCountermeasures: {
              heading: 'DHCP Snooping + Dynamic ARP Inspection (DAI)',
              points: [
                'Enable DHCP Snooping to build a trusted IP-to-MAC-to-Port binding database.',
                'Enforce Dynamic ARP Inspection on untrusted access ports to drop any ARP frame whose Sender IP/MAC mismatches the snooping table.',
                'Set native VLAN to an unused isolated ID (e.g., VLAN 999) and disable DTP (switchport nonegotiate).',
              ],
              artifact: {
                title: 'Switch DAI & Trunk Hardening Config',
                language: 'text',
                code: `ip dhcp snooping
ip dhcp snooping vlan 10,20
ip arp inspection vlan 10,20
interface GigabitEthernet0/1
  switchport mode access
  switchport access vlan 20
  switchport nonegotiate
  ip arp inspection limit rate 15`,
              },
            },
            knowledgeCheck: {
              question: 'Which switch control directly stops gratuitous ARP cache poisoning on access ports?',
              options: [
                'Dynamic ARP Inspection (DAI) backed by the DHCP Snooping binding table',
                'Spanning Tree Protocol (STP) BPDU Guard',
                'Enabling Jumbo Frames (MTU 9000)',
              ],
              correctIndex: 0,
              explanation:
                'DAI validates every incoming ARP packet against the trusted IP-to-MAC bindings learned via DHCP Snooping (or static ARP ACLs), dropping forged replies.',
            },
          },
        ],
      },
      {
        id: 'net-m2',
        number: '02',
        title: 'Covert Channels, TLS Inspection & Lateral Movement',
        objective: 'Detect high-entropy DNS C2 tunnels and Kerberos ticket abuse in enterprise traffic.',
        lessons: [
          {
            id: 'net-m2-l1',
            title: 'DNS Tunneling, Shannon Entropy & TLS JA3/JA4 Fingerprinting',
            durationMinutes: 40,
            frameworkRef: 'MITRE ATT&CK T1071.004 · T1573',
            summary:
              'Identify data exfiltration hidden inside DNS TXT/A labels and classify malicious implants by TLS ClientHello extension ordering.',
            architectureOverview: [
              'Even in strictly firewalled egress zones, UDP/53 recursion to internal resolvers is frequently permitted. Malware encodes stolen bytes in Base32/hex inside subdomain labels (e.g., 7a9f8c2d.c2-relay.example), causing subdomain character Shannon entropy to spike above 3.5 bits/char compared to normal English hostnames (~1.8–2.6).',
              'For encrypted HTTPS C2, TLS ClientHello messages remain plaintext prior to key exchange. Fingerprinting cipher suites, ALPNs, and elliptic curve extensions (JA3/JA4) exposes Go/Python/Cobalt Strike beacons masquerading as browsers.',
            ],
            attackMechanics: {
              heading: 'Hex-Encoded DNS Exfiltration Beacon',
              points: [
                'Implant chunks sensitive archive into 63-byte labels and issues unique non-cached TXT queries.',
                'High NXDOMAIN ratio and single-client query bursts to rare newly registered domains signal active tunneling.',
              ],
              artifact: {
                title: 'DNS Subdomain Entropy Analyzer (Python)',
                language: 'python',
                code: `import math
from collections import Counter

def shannon_entropy(label: str) -> float:
    counts = Counter(label)
    total = len(label)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())

print(shannon_entropy("updates"))                    # ~2.52 bits/char (benign)
print(shannon_entropy("7a9f8c2d1e4b6a0c9f3e2d1a"))   # ~3.75+ bits/char (tunnel)`,
              },
            },
            defenseCountermeasures: {
              heading: 'DNS Response Policy Zones (RPZ) & Suricata JA4 Rules',
              points: [
                'Block direct outbound UDP/TCP 53 from endpoints; force all resolution through recursive resolvers enforcing RPZ threat feeds and max label-length alerts.',
                'Deploy Suricata rules alerting on DNS TXT query bursts > 50/min per host or JA4 mismatch against declared User-Agent.',
              ],
              artifact: {
                title: 'Suricata DNS Tunnel & JA4 Signature',
                language: 'text',
                code: `alert dns any any -> any 53 (msg:"High-Entropy DNS TXT Tunnel Suspect"; \
  dns.query; content:"TXT"; pcre:"/^[a-f0-9]{20,}\\./i"; \
  threshold:type both, track by_src, count 5, seconds 60; sid:9001042; rev:1;)`,
              },
            },
            knowledgeCheck: {
              question: 'Why does JA4 fingerprinting remain effective even when C2 traffic uses TLS 1.3?',
              options: [
                'The TLS ClientHello (cipher suites, extensions, ALPN, supported groups) is transmitted in plaintext before encryption keys are negotiated.',
                'TLS 1.3 encrypts only the payload after the HTTP GET line.',
                'JA4 decrypts ephemeral X25519 keys using server certificates.',
              ],
              correctIndex: 0,
              explanation:
                'TLS 1.3 encrypts certificates and extensions after ServerHello, but the initial ClientHello handshake parameters remain observable in cleartext on the wire.',
            },
          },
          {
            id: 'net-m2-l2',
            title: 'Kerberos Lateral Movement: Kerberoasting & AS-REP Roasting',
            durationMinutes: 40,
            frameworkRef: 'RFC 4120 · MITRE ATT&CK T1558.003',
            summary:
              'Inspect KRB_TGS_REQ / KRB_AS_REP ticket exchanges on the wire and eliminate RC4 downgrade and weak SPN service passwords.',
            architectureOverview: [
              'Any authenticated domain user can request a TGS service ticket (KRB_TGS_REQ) for any Service Principal Name (SPN). Because the service ticket is encrypted with the service account NTLM/AES key, attackers request tickets encrypted with weak RC4-HMAC (etype 23) and crack them offline without generating failed-login lockouts.',
            ],
            attackMechanics: {
              heading: 'RC4 Downgrade TGS Request',
              points: [
                'Attacker queries AD LDAP for user objects with populated servicePrincipalName attributes.',
                'Requests TGS specifying etype 23 (RC4-HMAC) to maximize offline GPU hashcat cracking speed.',
              ],
              artifact: {
                title: 'Wireshark Filter for RC4 Kerberoasting',
                language: 'text',
                code: `# Detect TGS-REQ requesting RC4-HMAC (etype 23) across multiple SPNs
kerberos.msg_type == 12 && kerberos.etype == 23`,
              },
            },
            defenseCountermeasures: {
              heading: 'gMSA Accounts & AES256-Only Enforcement',
              points: [
                'Migrate service accounts to Group Managed Service Accounts (gMSA) with 120-character auto-rotated cryptographic passwords.',
                'Disable RC4-HMAC (etype 23) via Group Policy (Network security: Configure encryption types allowed for Kerberos) and monitor Event ID 4769 with Ticket Encryption Type 0x17.',
              ],
              artifact: {
                title: 'PowerShell Audit for Vulnerable SPNs',
                language: 'powershell',
                code: `Get-ADUser -Filter {ServicePrincipalName -ne "$null"} -Properties ServicePrincipalName,msDS-SupportedEncryptionTypes |
  Where-Object { $_."msDS-SupportedEncryptionTypes" -lt 8 } |
  Select-Object SamAccountName, ServicePrincipalName`,
              },
            },
            knowledgeCheck: {
              question: 'Which Kerberos Event ID and encryption type value indicate potential RC4 Kerberoasting in Windows Domain Controller logs?',
              options: [
                'Event ID 4769 (Service Ticket Requested) with Ticket Encryption Type 0x17 (RC4-HMAC)',
                'Event ID 4625 (Failed Logon) with Logon Type 2',
                'Event ID 4688 with etype 0x12 (AES256)',
              ],
              correctIndex: 0,
              explanation:
                'Event ID 4769 logs every TGS request; etype 0x17 corresponds to RC4-HMAC, which is heavily favored by Kerberoasting tools unless disabled.',
            },
          },
        ],
      },
    ],
    exam: [
      {
        id: 'net-q1',
        scenario: 'During PCAP triage, host 198.51.100.77 sends 400 TCP packets to ports 21-1024 on 10.20.1.50 with Flags=SYN, Window=1024, and immediately replies with RST whenever 10.20.1.50 sends SYN-ACK.',
        question: 'Which reconnaissance technique is occurring and why might user-space application logs remain empty?',
        options: [
          'A TCP Connect scan; user-space drops connections after banner grab.',
          'A Half-Open SYN scan; the 3-way handshake never reaches ESTABLISHED so accept() never returns a socket to the daemon.',
          'An XMAS scan; FIN/PSH/URG flags bypass the IP stack.',
          'A UDP reflection flood.',
        ],
        correctIndex: 1,
        explanation:
          'Half-open SYN scans tear down the connection with RST upon receiving SYN-ACK, keeping the socket out of the ESTABLISHED queue read by accept().',
        domain: 'TCP/IP Reconnaissance',
      },
      {
        id: 'net-q2',
        scenario: 'Wireshark shows repeated DNS TXT queries from 10.20.4.99 to "*.c2-relay.example" where the leftmost subdomain label is 48 hex characters with Shannon entropy 4.38.',
        question: 'What is the most effective architectural mitigation to stop this channel across all endpoints?',
        options: [
          'Disable ICMP Echo Replies on the perimeter router.',
          'Block direct egress UDP/TCP 53 from workstations and enforce recursive DNS RPZ filtering + query rate/entropy thresholds.',
          'Switch workstation interfaces from DHCP to static IPv4.',
          'Enable TCP SYN cookies on the DNS server.',
        ],
        correctIndex: 1,
        explanation:
          'Forcing DNS through an internal resolver with RPZ blocklists and blocking direct port 53 egress eliminates uncontrolled recursive C2 tunneling.',
        domain: 'Covert Channels',
      },
      {
        id: 'net-q3',
        scenario: 'Users on VLAN 20 experience intermittent HTTPS certificate warnings and gateway MAC flapping on switch port Gi0/14.',
        question: 'Which switch-level combination prevents an endpoint from forging gateway ARP replies?',
        options: [
          'PortFast + BPDU Guard',
          'DHCP Snooping combined with Dynamic ARP Inspection (DAI)',
          '802.1Q Trunking on access ports',
          'SPAN port mirroring',
        ],
        correctIndex: 1,
        explanation:
          'DHCP Snooping builds the authoritative IP-MAC-port binding table that DAI enforces on every ARP packet.',
        domain: 'Layer 2 Security',
      },
      {
        id: 'net-q4',
        scenario: 'You observe Kerberos Event ID 4769 on DC-01 for SPN "MSSQLSvc/db01.corp:1433" with Ticket Encryption Type 0x17 originating from a non-DBA workstation.',
        question: 'What attack is likely underway and what is the strongest remediation?',
        options: [
          'Pass-the-Ticket; rotate the workstation local administrator password.',
          'Kerberoasting; migrate the service account to a gMSA and enforce AES256-only Kerberos encryption.',
          'ARP Spoofing; enable TLS 1.3.',
          'SYN Flood; increase tcp_max_syn_backlog.',
        ],
        correctIndex: 1,
        explanation:
          'TGS requests specifying etype 0x17 (RC4) for high-privilege SPNs are classic Kerberoasting; gMSAs with long auto-rotated keys and AES256 prevent offline cracking.',
        domain: 'Active Directory Network Security',
      },
      {
        id: 'net-q5',
        scenario: 'An analyst wants to filter a PCAP in tshark for TLS ClientHello packets to compute JA3/JA4 fingerprints.',
        question: 'Which display filter isolates TLS ClientHello handshake messages?',
        options: [
          'tls.handshake.type == 1',
          'tcp.flags.syn == 1',
          'http.request.method == "GET"',
          'dns.flags.response == 0',
        ],
        correctIndex: 0,
        explanation:
          'In TLS handshake protocol, HandshakeType 1 corresponds to ClientHello.',
        domain: 'TLS Forensics',
      },
    ],
  },
  {
    id: 'web-app-pentesting',
    code: 'SEC-302',
    title: 'Web Application Penetration Testing',
    subtitle:
      'Exploit and remediate SQL injection ASTs, SSRF cloud metadata pivots, JWT cryptographic flaws, DOM XSS, and HTTP request smuggling.',
    track: 'Application Security',
    difficulty: 'Advanced',
    durationHours: 16,
    coverImage: '/src/assets/images/course_appsec_architecture_1796975532107.jpg',
    tools: ['Burp Suite', 'sqlmap', 'jwt_tool', 'ffuf', 'Node.js', 'CSP Evaluator'],
    prerequisites: [
      'HTTP/1.1 & HTTP/2 protocol semantics',
      'Relational SQL and modern JavaScript/TypeScript fluency',
    ],
    outcomes: [
      'Trace SQL injection across Union, Blind Boolean, and Time-Based AST contexts and enforce strict parameterization',
      'Exploit and harden JWT signature verification against alg:none, RS256-to-HS256 confusion, and kid traversal',
      'Mitigate SSRF URL parser differentials, IMDSv2 metadata leakage, and CL.TE request smuggling',
    ],
    labId: 'web-exploit',
    labTitle: 'Live HTTP Exploit & Patch Workbench',
    labSummary:
      'Craft SQL injection and JWT alg:none payloads against a simulated vulnerable API, inspect the executed backend AST/JWT trace to capture flags, then deploy the hardened patch.',
    modules: [
      {
        id: 'web-m1',
        number: '01',
        title: 'Injection ASTs & Server-Side Request Forgery',
        objective: 'Analyze SQL query parse trees and cloud metadata SSRF bypasses.',
        lessons: [
          {
            id: 'web-m1-l1',
            title: 'SQL Injection: Union Extraction, Blind Inference & AST Binding',
            durationMinutes: 40,
            frameworkRef: 'OWASP A03:2021 · CWE-89',
            summary:
              'Go beyond naive quote escaping to understand SQL lexical tokenization, UNION column alignment, and why prepared statements isolate data from grammar.',
            architectureOverview: [
              'SQL injection occurs whenever untrusted string input is concatenated before the database engine parses the SQL Abstract Syntax Tree (AST). Even if single quotes are filtered, unquoted numeric ORDER BY / LIMIT parameters or second-order stored payloads can alter AST structure.',
              'Prepared statements compile the SQL grammar tree first with placeholder nodes (?), binding user bytes strictly as scalar literals at execution time so no token can ever promote into a SQL keyword.',
            ],
            attackMechanics: {
              heading: 'Union Column Enumeration & Blind Time Inference',
              points: [
                'Determine query projection count via ORDER BY N or UNION SELECT NULL,NULL,NULL until column types align.',
                'When responses suppress rows/errors, conditional predicates (CASE WHEN (substring(secret,1,1)=\'F\') THEN pg_sleep(3) ELSE 0 END) exfiltrate data bit-by-bit.',
              ],
              artifact: {
                title: 'Vulnerable String Concatenation & Union Payload',
                language: 'typescript',
                code: `// VULNERABLE: Input alters SQL AST directly
const sql = \`SELECT id, username, role FROM users WHERE username = '\${req.body.username}'\`;

// EXPLOIT PAYLOAD:
// ' UNION SELECT 1, username, password_hash FROM admin_secrets--`,
              },
            },
            defenseCountermeasures: {
              heading: 'Parameterized Prepared Statements & Identifier Allowlisting',
              points: [
                'Use parameterized queries ($1 / ?) for every scalar value across ORM and raw drivers.',
                'For dynamic column names or sort directions (which cannot be bound as parameters), validate against a strict compile-time Map/allowlist.',
              ],
              artifact: {
                title: 'Hardened Parameterized Query & Sort Allowlist',
                language: 'typescript',
                code: `const ALLOWED_SORT = new Set(['created_at', 'username']);
const sortCol = ALLOWED_SORT.has(req.query.sort) ? req.query.sort : 'created_at';

const result = await db.query(
  \`SELECT id, username, role FROM users WHERE username = $1 ORDER BY \${sortCol} ASC\`,
  [req.body.username]
);`,
              },
            },
            knowledgeCheck: {
              question: 'Why are ORDER BY column names still vulnerable to SQL injection even in an application that uses parameterized queries everywhere else?',
              options: [
                'SQL placeholders (?) bind scalar values, not SQL identifiers (table/column names), forcing developers to validate dynamic sort columns against an explicit allowlist.',
                'Prepared statements do not apply to SELECT queries.',
                'ORDER BY automatically executes stored procedures.',
              ],
              correctIndex: 0,
              explanation:
                'Database drivers cannot parameterize column or table identifiers; dynamic ORDER BY clauses must be mapped through a strict server-side allowlist.',
            },
          },
          {
            id: 'web-m1-l2',
            title: 'SSRF, URL Parser Differentials & Cloud IMDSv2 Bypass',
            durationMinutes: 35,
            frameworkRef: 'OWASP A10:2021 · CWE-918',
            summary:
              'Explore how alternate IP encodings, HTTP redirects, and DNS rebinding bypass naive SSRF regexes to reach internal metadata endpoints.',
            architectureOverview: [
              'Server-Side Request Forgery allows an attacker to coerce a backend service (webhook fetcher, PDF renderer, image proxy) into issuing HTTP requests to loopback or link-local cloud metadata (169.254.169.254).',
              'Blocklists checking for "127.0.0.1" or "169.254" routinely fail against decimal IPv4 (2852039166), IPv6-mapped addresses (::ffff:169.254.169.254), HTTP 302 redirects, or DNS rebinding where TTL=0 resolves publicly on check and privately on fetch.',
            ],
            attackMechanics: {
              heading: 'Link-Local Encoding & Redirect Pivot',
              points: [
                'Supplying http://0xa9fea9fe/latest/meta-data/iam/security-credentials/ bypasses naive string checks for 169.254.169.254.',
                'Returning HTTP 302 Location: http://169.254.169.254/ from an attacker-controlled domain bypasses pre-flight host validation when the HTTP client auto-follows redirects.',
              ],
              artifact: {
                title: 'SSRF Filter Bypass Variants',
                language: 'text',
                code: `http://169.254.169.254/latest/meta-data/
http://2852039166/latest/meta-data/          # Decimal IPv4
http://[::ffff:169.254.169.254]/             # IPv4-mapped IPv6
http://attacker.example/redirect-to-imds     # 302 redirect bypass`,
              },
            },
            defenseCountermeasures: {
              heading: 'DNS-Pinned Socket Validation + AWS IMDSv2',
              points: [
                'Enforce AWS IMDSv2 (HttpTokens: required), requiring a PUT session token with X-aws-ec2-metadata-token-ttl-seconds and HopLimit=1.',
                'Resolve DNS once, verify the resulting IP is not in RFC1918 / loopback / link-local CIDR ranges, connect directly to the resolved IP with Host header preserved, and disable HTTP redirects.',
              ],
              artifact: {
                title: 'Post-Resolution IP Verification Pattern',
                language: 'typescript',
                code: `const { address } = await dns.lookup(parsed.hostname);
if (isPrivateOrLinkLocal(address)) {
  throw new Error('Blocked SSRF target IP');
}
// Connect with redirect: 'manual' and pinned IP socket`,
              },
            },
            knowledgeCheck: {
              question: 'How does AWS IMDSv2 mitigate classic read-only SSRF vulnerabilities in image proxies or PDF renderers?',
              options: [
                'It requires an initial PUT request with a custom header (X-aws-ec2-metadata-token-ttl-seconds) to mint a session token before GET requests succeed.',
                'It disables HTTP on port 80 completely.',
                'It encrypts responses using the EC2 keypair.',
              ],
              correctIndex: 0,
              explanation:
                'Most SSRF primitives only allow attacker control over GET URLs; IMDSv2 blocks simple GETs and open-proxy forwards by requiring a PUT token exchange and TTL hop limit of 1.',
            },
          },
        ],
      },
      {
        id: 'web-m2',
        number: '02',
        title: 'Authentication Pitfalls, DOM XSS & Request Smuggling',
        objective: 'Audit JWT verification libraries, CSP Trusted Types, and HTTP proxy desynchronization.',
        lessons: [
          {
            id: 'web-m2-l1',
            title: 'Broken Object Authorization (BOLA) & JWT Cryptographic Attacks',
            durationMinutes: 40,
            frameworkRef: 'OWASP API1:2023 · CWE-347',
            summary:
              'Exploit alg:none acceptance, RS256-to-HS256 key confusion, and missing object-level ownership checks.',
            architectureOverview: [
              'JSON Web Tokens encode header.payload.signature in Base64URL. Because the header itself is untrusted user input, trusting the header\'s "alg" field without a pinned server allowlist leads to two classic critical bugs: accepting "alg": "none" with an empty signature, or switching asymmetric RS256 to symmetric HS256 signed with the server\'s public RSA key.',
            ],
            attackMechanics: {
              heading: 'Algorithm Downgrade & Key Confusion',
              points: [
                'Modify JWT header to {"alg":"none","typ":"JWT"}, elevate payload claim "role":"admin", and strip the signature trailing bytes (retaining the trailing dot).',
                'Under RS256->HS256 confusion, attacker signs the forged payload with HMAC-SHA256 using the publicly downloadable RSA public PEM.',
              ],
              artifact: {
                title: 'Vulnerable JWT Verify & Forged Header',
                language: 'typescript',
                code: `// VULNERABLE: No algorithms allowlist passed to verify()
const claims = jwt.verify(token, publicKeyPem);

// Forged decoded header: { "alg": "none", "typ": "JWT" }
// Forged decoded payload: { "sub": "user_4021", "role": "admin" }`,
              },
            },
            defenseCountermeasures: {
              heading: 'Pinned Algorithms Allowlist & Object Ownership Gates',
              points: [
                'Always pass explicit { algorithms: ["RS256"] } (never mixing symmetric and asymmetric algorithms in the same verifier).',
                'Reject tokens containing untrusted "jku", "x5u", or unvalidated "kid" file paths; validate object ownership on every API handler (`doc.ownerId === req.user.uid`).',
              ],
              artifact: {
                title: 'Hardened JWT Verification',
                language: 'typescript',
                code: `const claims = jwt.verify(token, RSA_PUBLIC_KEY, {
  algorithms: ['RS256'],
  issuer: 'https://auth.redline.internal',
  audience: 'redline-api',
});`,
              },
            },
            knowledgeCheck: {
              question: 'What causes RS256-to-HS256 JWT key confusion vulnerabilities?',
              options: [
                'The verification library accepts the header "alg": "HS256" and passes the server\'s public RSA key string directly as the symmetric HMAC secret.',
                'RSA-2048 keys are factored in polynomial time by the browser.',
                'Base64URL encoding leaks the private key.',
              ],
              correctIndex: 0,
              explanation:
                'When algorithms are not pinned, passing a public RSA key to a generic verify(token, key) lets an attacker sign a valid HS256 MAC using that public key.',
            },
          },
          {
            id: 'web-m2-l2',
            title: 'DOM XSS, Strict CSP & HTTP/1.1 Request Smuggling (CL.TE)',
            durationMinutes: 40,
            frameworkRef: 'CWE-79 · CWE-444',
            summary:
              'Defend client DOM sinks with strict nonce-based CSP + Trusted Types, and eliminate proxy/backend framing desynchronization.',
            architectureOverview: [
              'DOM XSS occurs entirely client-side when attacker-controlled sources (location.hash, postMessage) flow into dangerous sinks (innerHTML, eval) without hitting the server. Meanwhile, HTTP Request Smuggling exploits ambiguous Content-Length vs Transfer-Encoding framing between a reverse proxy and origin server.',
            ],
            attackMechanics: {
              heading: 'CL.TE Framing Desynchronization',
              points: [
                'Front-end proxy reads Content-Length (13 bytes) and forwards the full body, while the back-end origin prioritizes Transfer-Encoding: chunked, terminating at chunk 0 and poisoning the next user request on the pooled keep-alive socket.',
              ],
              artifact: {
                title: 'CL.TE Request Smuggling Frame',
                language: 'http',
                code: `POST /search HTTP/1.1
Host: target.example
Content-Length: 34
Transfer-Encoding: chunked

0

GET /admin/delete-user HTTP/1.1
X-Ignore: x`,
              },
            },
            defenseCountermeasures: {
              heading: 'HTTP/2 End-to-End & Nonce CSP + Trusted Types',
              points: [
                'Use HTTP/2 end-to-end between reverse proxy and origin (binary length-prefixed DATA frames eliminate CL/TE ambiguity) or reject ambiguous dual-header requests with 400.',
                'Enforce script-src \'nonce-<random>\' \'strict-dynamic\'; require-trusted-types-for \'script\' to neutralize DOM XSS sinks.',
              ],
              artifact: {
                title: 'Strict Defense-in-Depth Security Headers',
                language: 'http',
                code: `Content-Security-Policy: default-src 'self'; script-src 'nonce-9f8a7b6c' 'strict-dynamic'; object-src 'none'; base-uri 'none'; require-trusted-types-for 'script'`,
              },
            },
            knowledgeCheck: {
              question: 'Why does upgrading proxy-to-origin transport to native HTTP/2 eliminate classic CL.TE request smuggling?',
              options: [
                'HTTP/2 uses explicit binary frame length fields per stream instead of newline-delimited Transfer-Encoding chunk headers.',
                'HTTP/2 disables POST requests.',
                'HTTP/2 compresses all headers with Brotli.',
              ],
              correctIndex: 0,
              explanation:
                'HTTP/2 frames carry an unambiguous 24-bit binary payload length field, removing Content-Length vs Transfer-Encoding parser disagreement.',
            },
          },
        ],
      },
    ],
    exam: [
      {
        id: 'web-q1',
        scenario: 'A Node.js API verifies session cookies using jsonwebtoken.verify(token, process.env.JWT_PUBLIC_KEY) without an options object.',
        question: 'Which attack can an adversary perform if they hold the server public key?',
        options: [
          'Forge an admin token by changing header alg to HS256 and signing with the public RSA key bytes.',
          'Extract the server private RSA key from the signature.',
          'Trigger a SQL injection in PostgreSQL.',
          'Bypass TLS certificate pinning.',
        ],
        correctIndex: 0,
        explanation:
          'Without { algorithms: ["RS256"] }, jwt.verify trusts the incoming HS256 header and treats the public PEM as an HMAC secret.',
        domain: 'Authentication & JWT',
      },
      {
        id: 'web-q2',
        scenario: 'An application fetches user-provided webhook URLs after verifying the hostname does not start with "127." or "169.254.".',
        question: 'Which payload still reaches AWS instance metadata?',
        options: [
          'https://example.com/webhook',
          'http://2852039166/latest/meta-data/ or an HTTP 302 redirect to 169.254.169.254',
          'ftp://localhost:21',
          'http://8.8.8.8/',
        ],
        correctIndex: 1,
        explanation:
          '2852039166 is the 32-bit decimal encoding of 169.254.169.254, and unblocked HTTP redirects bypass pre-flight hostname checks.',
        domain: 'SSRF',
      },
      {
        id: 'web-q3',
        scenario: 'Every WHERE clause in an analytics endpoint uses $1/$2 parameterized bindings, yet penetration testers still inject SQL via ?sort=name.',
        question: 'Why did parameterization fail to protect ?sort= and how do you fix it?',
        options: [
          'PostgreSQL ignores $1 bindings on GET requests.',
          'SQL placeholders cannot bind column identifiers; validate the sort field against a strict server-side allowlist.',
          'Add single quotes around $1 in ORDER BY.',
          'Enable CORS.',
        ],
        correctIndex: 1,
        explanation:
          'ORDER BY targets identifiers rather than values, so dynamic sorting requires mapping user input through a fixed allowlist.',
        domain: 'SQL Injection',
      },
      {
        id: 'web-q4',
        scenario: 'A React application never uses dangerouslySetInnerHTML, but a third-party script assigns location.hash directly to element.innerHTML.',
        question: 'Which browser policy stops arbitrary string execution at DOM sinks even if an injection path exists?',
        options: [
          'X-Frame-Options: DENY',
          'CSP require-trusted-types-for \'script\'',
          'Strict-Transport-Security',
          'SameSite=Lax cookies',
        ],
        correctIndex: 1,
        explanation:
          'Trusted Types forces dangerous DOM sinks like innerHTML to accept only typed TrustedHTML objects created by vetted sanitizer policies.',
        domain: 'DOM XSS & CSP',
      },
      {
        id: 'web-q5',
        scenario: 'A reverse proxy honors Content-Length while the backend Node server honors Transfer-Encoding: chunked on HTTP/1.1 keep-alive connections.',
        question: 'What vulnerability class does this discrepancy create?',
        options: [
          'BOLA / IDOR',
          'CL.TE HTTP Request Smuggling',
          'Padding Oracle Decryption',
          'ARP Spoofing',
        ],
        correctIndex: 1,
        explanation:
          'Front-end Content-Length vs back-end Transfer-Encoding desynchronization is classic CL.TE request smuggling.',
        domain: 'HTTP Protocol Security',
      },
    ],
  },
];

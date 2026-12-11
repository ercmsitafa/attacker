import { Course, SkillPath } from '../types/curriculum';

export const SYSTEMS_AD_DFIR_COURSES: Course[] = [
  {
    id: 'rust-cpp-systems-security',
    code: 'SEC-370',
    title: 'Memory-Safe Systems Security in Rust & C++20',
    subtitle:
      'Audit heap use-after-free, integer wraparound, and spatial bounds bugs in C++20, then enforce ownership, lifetimes, and safe FFI boundaries in Rust.',
    track: 'Systems & Memory',
    difficulty: 'Expert',
    durationHours: 16,
    tools: ['g++ (C++20)', 'ASan/UBSan', 'Rust Ownership', 'Miri', 'cargo-fuzz'],
    prerequisites: ['SEC-330 Binary Exploitation', 'C++ or Rust systems programming fundamentals'],
    outcomes: [
      'Detect and fix heap use-after-free, double-free, and unchecked std::span slices in C++20',
      'Audit Rust unsafe FFI boundaries, raw pointer lifetimes, and unchecked slice panics',
      'Build zero-copy network packet parsers resilient to integer overflow and fuzzing',
    ],
    labId: 'rust-cpp-memory',
    labTitle: 'Native C++20 Compiler & Rust Memory-Safety Workbench',
    labSummary:
      'Write, compile, and run real native C++20 security algorithms with g++ on the backend and audit Rust ownership & bounds guarantees.',
    modules: [
      {
        id: 'sec370-mod1',
        number: '01',
        title: 'C++20 Spatial Safety, Integer Wraparound & Sanitizers',
        objective: 'Eliminate memory corruption primitives in high-throughput network parsers.',
        lessons: [
          {
            id: 'sec370-l1',
            title: 'Eliminating Buffer Overflows & Integer Wraparound with std::span',
            durationMinutes: 48,
            frameworkRef: 'CWE-119 · CWE-190 · MITRE ATT&CK T1203',
            summary:
              'Contrast raw pointer + length C++ parsers vulnerable to signedness wraparound with bounds-checked C++20 std::span and checked arithmetic.',
            architectureOverview: [
              'High-performance packet dissectors written in C and legacy C++ often cast untrusted 16-bit or 32-bit length prefixes into signed integers before allocating or copying payload bytes.',
              'Modern C++20 introduces std::span, std::bit_cast, and sanitizer-backed bounds checks (-fsanitize=address,undefined) that eliminate spatial corruption while retaining zero-overhead performance.',
            ],
            attackMechanics: {
              heading: 'Signed Length Wraparound Bypassing Bounds Check',
              points: [
                'If `int len` is negative from a malformed TLV header, `if (len < max_buf)` passes silently before converting to an unsigned `size_t` inside `memcpy`, triggering a massive heap overflow.',
                'Dangling iterators or raw `T*` pointers after `std::vector::push_back` reallocation cause deterministic use-after-free primitives.',
              ],
              artifact: {
                title: 'vulnerable_tlv.cpp',
                language: 'cpp',
                code: `// VULNERABLE: Signedness mismatch + raw memcpy
void parse_frame(const uint8_t* pkt, int len) {
  char buf[64];
  if (len <= 64) { // Negative len bypasses upper bound!
    std::memcpy(buf, pkt, static_cast<size_t>(len));
  }
}`,
              },
            },
            defenseCountermeasures: {
              heading: 'C++20 std::span + Checked Unsigned Bounds',
              points: [
                'Accept `std::span<const uint8_t>` so pointer and length are bound atomically.',
                'Perform arithmetic in unsigned `size_t` with overflow checks before slicing via `.subspan()`.',
              ],
              artifact: {
                title: 'hardened_tlv.cpp',
                language: 'cpp',
                code: `#include <span>
#include <cstdint>
#include <optional>

std::optional<std::span<const uint8_t>> slice_tlv(
    std::span<const uint8_t> frame, size_t offset, size_t len) {
  if (offset > frame.size() || len > frame.size() - offset) {
    return std::nullopt;
  }
  return frame.subspan(offset, len);
}`,
              },
            },
            knowledgeCheck: {
              question:
                'Why does `if (offset + len > size)` fail as a bounds check on untrusted packet offsets in C/C++?',
              options: [
                '`offset + len` can overflow and wrap around to a small integer below `size`, bypassing the check',
                'Because `std::span` only supports 16-bit lengths',
                'Because C++20 disables unsigned addition',
                'Because `>` ignores constant variables',
              ],
              correctIndex: 0,
              explanation:
                'Integer wraparound lets large `offset + len` values wrap past SIZE_MAX to tiny values; always check `offset <= size && len <= size - offset`.',
            },
          },
          {
            id: 'sec370-l2',
            title: 'Rust Ownership, Non-Panicking Parsers & Unsafe FFI Auditing',
            durationMinutes: 45,
            frameworkRef: 'CWE-416 · CWE-787 · RustBelt Memory Model',
            summary:
              'Design zero-copy Rust parsers that eliminate use-after-free at compile time and isolate unavoidable FFI calls safely.',
            architectureOverview: [
              'Rust enforces aliasing XOR mutability through its borrow checker, preventing concurrent mutation, double-free, and dangling pointers without garbage collection.',
              'However, denial-of-service panics via `.unwrap()` or unverified `unsafe { ... }` FFI shims reintroduce crash and memory-safety risks unless audited rigorously.',
            ],
            attackMechanics: {
              heading: 'Unchecked Indexing & Unsafe FFI Transmutation',
              points: [
                'Calling `payload[offset]` directly panics the worker thread when `offset >= payload.len()`, creating trivial remote DoS from a single malformed UDP frame.',
                'Wrapping C structs via `std::mem::transmute` without repr(C) layout validation risks uninitialized memory reads.',
              ],
              artifact: {
                title: 'unsafe_parser.rs',
                language: 'rust',
                code: `// RISK: Direct indexing panics + unchecked unsafe pointer read
pub fn read_header(pkt: &[u8]) -> u16 {
  let hi = pkt[0] as u16; // Panics on empty slice!
  let lo = unsafe { *pkt.as_ptr().add(1) } as u16; // OOB UB on 1-byte slice
  (hi << 8) | lo
}`,
              },
            },
            defenseCountermeasures: {
              heading: 'Fallible Result Parsing with Checked Slices',
              points: [
                'Use `.get(index)` and `try_into()` returning `Result<T, ParseError>` so malformed frames never panic.',
                'Prefer `#![forbid(unsafe_code)]` on all protocol parsing crates.',
              ],
              artifact: {
                title: 'safe_parser.rs',
                language: 'rust',
                code: `#![forbid(unsafe_code)]
pub fn read_header(pkt: &[u8]) -> Option<u16> {
  let bytes: [u8; 2] = pkt.get(0..2)?.try_into().ok()?;
  Some(u16::from_be_bytes(bytes))
}`,
              },
            },
            knowledgeCheck: {
              question:
                'Which Rust construct eliminates both out-of-bounds panics and memory corruption when extracting fixed headers from untrusted byte slices?',
              options: [
                'Using `.get(0..2)` with `try_into()` and `#![forbid(unsafe_code)]`',
                'Wrapping `slice.as_ptr().add()` inside `unsafe { ... }`',
                'Calling `.unwrap()` on `split_first()`',
                'Disabling the borrow checker with raw pointers',
              ],
              correctIndex: 0,
              explanation:
                '`.get(0..2)` returns `Option<&[u8]>` with zero panic paths, and `#![forbid(unsafe_code)]` guarantees spatial and temporal safety at compile time.',
            },
          },
        ],
      },
    ],
    exam: [
      {
        id: 'sys-q1',
        scenario: 'A C++20 network daemon accepts `uint32_t offset` and `uint32_t len` from an HTTP header.',
        question: 'Which condition prevents integer wraparound before reading from a `std::span<const uint8_t> buf`?',
        options: [
          'offset <= buf.size() && len <= buf.size() - offset',
          'offset + len <= buf.size()',
          '(int)len > 0 && offset < buf.size()',
          'sizeof(offset) == sizeof(buf)',
        ],
        correctIndex: 0,
        explanation: 'Checking subtraction against `buf.size() - offset` after verifying `offset <= buf.size()` eliminates unsigned addition wraparound.',
        domain: 'C++20 Bounds Safety',
      },
      {
        id: 'sys-q2',
        scenario: 'A Rust telemetry agent runs `#![forbid(unsafe_code)]` across its parser crate.',
        question: 'What risk remains if the parser still calls `packet[4]` and `.unwrap()` on external network bytes?',
        options: [
          'Thread panic leading to service denial-of-service (availability impact)',
          'Arbitrary heap buffer overflow write',
          'Silent ASLR bypass via double-free',
          'Kernel ring-0 privilege escalation',
        ],
        correctIndex: 0,
        explanation: 'Safe Rust prevents memory corruption, but unchecked indexing and `.unwrap()` intentionally panic and terminate the task on malformed input.',
        domain: 'Rust Availability Safety',
      },
      {
        id: 'sys-q3',
        scenario: 'Security CI compiles C++ unit tests for a TLS parser.',
        question: 'Which GCC/Clang flag combination detects both heap use-after-free and signed integer overflow at runtime?',
        options: [
          '-fsanitize=address,undefined -fno-omit-frame-pointer',
          '-O3 -s -DNDEBUG',
          '-Wall -fno-stack-protector',
          '-static -fomit-frame-pointer',
        ],
        correctIndex: 0,
        explanation: 'ASan catches spatial/temporal memory errors (UAF, OOB) while UBSan traps signed overflow and invalid shifts.',
        domain: 'Sanitizers & CI',
      },
      {
        id: 'sys-q4',
        scenario: 'A Rust library links against a legacy C crypto shared object via `extern "C"`.',
        question: 'Why must FFI wrapper functions be marked safe only after upholding pointer length, alignment, and lifetime invariants?',
        options: [
          'Rust’s borrow checker cannot inspect or guarantee invariants inside external C object code',
          'C code automatically runs inside a WebAssembly sandbox',
          'Rust disables DEP/NX across FFI calls',
          'FFI strips all AES encryption keys',
        ],
        correctIndex: 0,
        explanation: 'The Rust compiler trusts the programmer inside `unsafe` FFI blocks; violating C aliasing or bounds rules leads to memory corruption.',
        domain: 'FFI Security',
      },
      {
        id: 'sys-q5',
        scenario: 'A C++ vector stores active TLS session handles and hands out raw pointers `Session*` to callbacks.',
        question: 'Why does `sessions.push_back(...)` frequently cause a use-after-free vulnerability?',
        options: [
          'Vector reallocation moves elements to a new heap address, invalidating all outstanding `Session*` pointers',
          'Vectors allocate memory exclusively on the stack',
          'push_back zeroes out the vtable pointer',
          'push_back disables RELRO protections',
        ],
        correctIndex: 0,
        explanation: 'When capacity grows, `std::vector` allocates new storage and frees the old buffer, leaving existing raw pointers dangling.',
        domain: 'Temporal Memory Safety',
      },
    ],
  },
  {
    id: 'ad-kerberos-identity',
    code: 'SEC-380',
    title: 'Active Directory, Kerberos & Enterprise Identity Defense',
    subtitle:
      'Audit Kerberoasting, AS-REP Roasting, Unconstrained Delegation, and BloodHound ACL escalation graphs, then architect Tiered Admin & Protected Users.',
    track: 'Cryptography & IAM',
    difficulty: 'Advanced',
    durationHours: 14,
    tools: ['BloodHound', 'Impacket', 'Rubeus', 'Event ID 4769', 'Tiered Admin'],
    prerequisites: ['SEC-301 Network Forensics', 'Active Directory DNS & LDAP basics'],
    outcomes: [
      'Detect Kerberoasting TGS-REQ RC4 (0x17) anomalies in Windows Security logs',
      'Eliminate BloodHound WriteDacl / GenericAll shadow credential escalation chains',
      'Implement Protected Users, AES-256 Kerberos enforcement, and Tier-0 isolation',
    ],
    labId: 'ad-kerberos',
    labTitle: 'Kerberos Ticket & AD ACL Hardening Simulator',
    labSummary:
      'Audit enterprise Active Directory SPNs, delegation flags, and Security Event 4769 logs to shut down lateral movement paths.',
    modules: [
      {
        id: 'sec380-mod1',
        number: '01',
        title: 'Kerberos Protocol Attacks & Tier-0 Isolation',
        objective: 'Stop offline ticket cracking and delegation token theft.',
        lessons: [
          {
            id: 'sec380-l1',
            title: 'Kerberoasting (RC4 0x17), Delegation Abuse & Tier-0 Hardening',
            durationMinutes: 46,
            frameworkRef: 'MITRE ATT&CK T1558.003 · Windows Event 4769',
            summary:
              'Analyze how any authenticated domain user can request service tickets encrypted with a service account’s RC4 hash and how defenders detect and neutralize it.',
            architectureOverview: [
              'In Kerberos v5, any domain-authenticated user can request a TGS ticket (KRB_TGS_REQ) for any Service Principal Name (SPN) in the directory.',
              'If the service account permits legacy RC4-HMAC (etype 0x17) and uses a human-chosen password, attackers extract the encrypted ticket part from memory and crack it offline without touching the service host.',
            ],
            attackMechanics: {
              heading: 'Offline Kerberoasting via RC4 Downgrade Request',
              points: [
                'Adversaries query LDAP for `(servicePrincipalName=*)` on user objects, ignoring computer accounts.',
                'Specifying `etype = 23 (RC4-HMAC)` forces the KDC to wrap the TGS with the account’s NTLM hash when AES-only enforcement is disabled.',
              ],
              artifact: {
                title: 'kerberoast_event_4769.log',
                language: 'json',
                code: `{
  "EventID": 4769,
  "TargetUserName": "svc_sql_prod@CORP.LOCAL",
  "ServiceName": "MSSQLSvc/db01.corp.local:1433",
  "TicketEncryptionType": "0x17",
  "TicketOptions": "0x40810000",
  "IpAddress": "::ffff:10.10.55.14"
}`,
              },
            },
            defenseCountermeasures: {
              heading: 'gMSA Accounts + AES-256 Enforcement + Protected Users',
              points: [
                'Migrate human-managed service accounts to Group Managed Service Accounts (gMSA) with 240-byte machine-rotated random passwords.',
                'Enforce `msDS-SupportedEncryptionTypes = 0x18` (AES128/AES256 only) and place Tier-0 admins into the `Protected Users` security group.',
              ],
              artifact: {
                title: 'harden_ad_kerberos.ps1',
                language: 'powershell',
                code: `# Disable legacy RC4 Kerberos & enforce gMSA / Protected Users
Set-ADUser -Identity "svc_sql_prod" -KerberosEncryptionType AES256
Add-ADGroupMember -Identity "Protected Users" -Members "tier0_admin"
# Alert on any Event 4769 with TicketEncryptionType == 0x17`,
              },
            },
            knowledgeCheck: {
              question:
                'Which combination neutralizes Kerberoasting without breaking valid SQL or IIS service authentication?',
              options: [
                'Migrating service accounts to gMSA (240-byte random keys) and restricting Kerberos encryption to AES-256',
                'Granting Domain Admin privileges to every service account',
                'Disabling Kerberos and reverting to NTLMv1',
                'Deleting all SPNs from domain controllers',
              ],
              correctIndex: 0,
              explanation:
                'gMSA accounts automatically rotate 120-character/240-byte cryptographically random passwords, making offline brute force infeasible even if a TGS is captured.',
            },
          },
        ],
      },
    ],
    exam: [
      {
        id: 'ad-q1',
        scenario: 'SIEM logs show a workstation requesting 42 TGS tickets (Event 4769) within 3 seconds with encryption type `0x17`.',
        question: 'What attack technique is occurring?',
        options: [
          'Kerberoasting (RC4-HMAC TGS extraction for offline cracking)',
          'ARP cache poisoning on Layer 2',
          'BGP route hijacking',
          'DNS cache snooping',
        ],
        correctIndex: 0,
        explanation: 'Burst Event ID 4769 requests requesting etype 0x17 across multiple SPNs is the classic signature of Kerberoasting.',
        domain: 'Kerberos Detection',
      },
      {
        id: 'ad-q2',
        scenario: 'An application server has `TrustedForDelegation = True` (Unconstrained Delegation) in Active Directory.',
        question: 'What severe lateral movement risk does Unconstrained Delegation create if that server is compromised?',
        options: [
          'Anyone authenticating to the server caches their plaintext TGT in LSASS memory, allowing full impersonation',
          'It disables TLS 1.3 on all domain browsers',
          'It deletes the SYSVOL share',
          'It forces DNS TTL to zero',
        ],
        correctIndex: 0,
        explanation: 'Unconstrained delegation forwards callers’ TGTs directly into the target server’s LSASS memory, enabling instant domain admin takeover if a Tier-0 user connects.',
        domain: 'AD Delegation',
      },
      {
        id: 'ad-q3',
        scenario: 'An analyst discovers `HelpDesk_Group` holds `WriteDacl` permissions on the `Domain Admins` OU.',
        question: 'Why must this ACL edge be revoked immediately?',
        options: [
          'Any HelpDesk member can modify the DACL to grant themselves DCSync (Replicating Directory Changes) rights',
          'WriteDacl prevents password resets',
          'WriteDacl encrypts the NTDS.dit database with AES',
          'It blocks LDAP port 636',
        ],
        correctIndex: 0,
        explanation: 'WriteDacl lets an attacker grant themselves `DS-Replication-Get-Changes-All` or `GenericAll`, enabling immediate DCSync credential dumping.',
        domain: 'AD ACL Escalation',
      },
      {
        id: 'ad-q4',
        scenario: 'Tier-0 Domain Admins currently sign into regular employee workstations to investigate helpdesk tickets.',
        question: 'Which control eliminates credential theft from workstation compromise?',
        options: [
          'Enforce Strict AD Tiering (PAWs only for Tier-0) + Protected Users group membership',
          'Change admin passwords once a year',
          'Use NTLM pass-through authentication',
          'Share a single admin account across the SOC',
        ],
        correctIndex: 0,
        explanation: 'Privileged Access Workstations (PAWs) prevent Tier-0 tokens from ever caching on lower-tier endpoints, and Protected Users blocks NTLM/DES/RC4 caching.',
        domain: 'Tiered Administration',
      },
      {
        id: 'ad-q5',
        scenario: 'A service account has `DONT_REQ_PREAUTH` enabled in Active Directory.',
        question: 'What vulnerability does this flag introduce?',
        options: [
          'AS-REP Roasting: an attacker can request an encrypted AS-REP without knowing the password and crack it offline',
          'Golden Ticket immunity',
          'Automatic gMSA rotation',
          'Mandatory smartcard enforcement',
        ],
        correctIndex: 0,
        explanation: 'Disabling Kerberos pre-authentication lets any unauthenticated requester obtain an AS-REP encrypted with the user’s key for offline cracking.',
        domain: 'Kerberos Pre-Auth',
      },
    ],
  },
  {
    id: 'dfir-memory-ransomware',
    code: 'SEC-390',
    title: 'DFIR, Memory Forensics & Ransomware Containment',
    subtitle:
      'Construct filesystem MFT super-timelines, isolate unbacked RWX memory injections with Volatility 3, and execute sub-minute ransomware containment playbooks.',
    track: 'Defensive & Blue Team',
    difficulty: 'Advanced',
    durationHours: 14.5,
    tools: ['Volatility 3', 'Velociraptor', 'MFTECmd', 'KAPE', 'YARA'],
    prerequisites: ['SEC-305 SOC Operations & SIEM'],
    outcomes: [
      'Identify process hollowing and reflective DLL injection via VAD protection flags',
      'Correlate $MFT, $UsnJrnl, and Prefetch artifacts to reconstruct patient-zero entry',
      'Contain active ransomware lateral encryption without destroying volatile forensic evidence',
    ],
    labId: 'dfir-hunting',
    labTitle: 'DFIR Volatile RAM & Ransomware Triage Console',
    labSummary:
      'Analyze memory process trees, unbacked RWX VAD regions, and persistence timestamps to isolate patient zero and contain active encryption.',
    modules: [
      {
        id: 'sec390-mod1',
        number: '01',
        title: 'Volatile RAM Forensics & Ransomware Rapid Containment',
        objective: 'Preserve volatile memory artifacts while halting lateral spread.',
        lessons: [
          {
            id: 'sec390-l1',
            title: 'Detecting Reflective DLL Injection & Unbacked RWX Pages in RAM',
            durationMinutes: 44,
            frameworkRef: 'MITRE ATT&CK T1055.001 · Volatility 3 windows.malfind',
            summary:
              'Examine how in-memory implants evade disk scanners by allocating `PAGE_EXECUTE_READWRITE` regions unbacked by signed disk images.',
            architectureOverview: [
              'Legitimate executables map code sections from disk files with `PAGE_EXECUTE_READ` permissions backed by a file object in the Virtual Address Descriptor (VAD) tree.',
              'Fileless loaders allocate private anonymous memory via `VirtualAllocEx` with `PAGE_EXECUTE_READWRITE` (0x40) containing an MZ/PE header or shellcode trampoline.',
            ],
            attackMechanics: {
              heading: 'Anonymous RWX Shellcode Allocation Inside svchost.exe',
              points: [
                'Malware opens a legitimate suspended process, allocates a private RWX page, writes a decrypted C2 beacon, and resumes execution via `CreateRemoteThread` or APC queueing.',
              ],
              artifact: {
                title: 'volatility_malfind_output.txt',
                language: 'text',
                code: `PID: 4912  Process: svchost_upd.exe  Start VPN: 0x000001e4a0000000
Protection: PAGE_EXECUTE_READWRITE   Tag: VadS   PrivateMemory: 1
Hexdump: 4d 5a 90 00 03 00 00 00  |  MZ...... (Unbacked PE header in private RAM!)`,
              },
            },
            defenseCountermeasures: {
              heading: 'EDR Memory Triage & Host Containment Ordering',
              points: [
                'Capture a live memory snapshot or trigger Velociraptor `Windows.Memory.Acquisition` BEFORE rebooting (rebooting destroys RAM evidence!).',
                'Network-isolate the endpoint via EDR containment and revoke active Kerberos/OAuth sessions immediately.',
              ],
              artifact: {
                title: 'velociraptor_triage.vql',
                language: 'sql',
                code: `SELECT Pid, Name, Protection, Address
FROM Artifact.Windows.Detection.Malfind()
WHERE Protection =~ "EXECUTE_READWRITE" AND PrivateMemory = 1`,
              },
            },
            knowledgeCheck: {
              question:
                'During active malware triage, why should responders acquire RAM and isolate the network interface BEFORE powering off the host?',
              options: [
                'Powering off destroys volatile RAM containing unbacked implants, decrypted keys, and network sockets',
                'Powering off automatically emails keys to the attacker',
                'Network isolation converts RWX pages back into read-only pages',
                'RAM acquisition requires formatting the SSD first',
              ],
              correctIndex: 0,
              explanation:
                'Memory-resident malware, active C2 keys, and live process handles exist solely in volatile DRAM; always isolate on the network and dump memory prior to shutdown.',
            },
          },
        ],
      },
    ],
    exam: [
      {
        id: 'dfir-q1',
        scenario: 'Volatility 3 `windows.malfind` flags PID 4912 with `PrivateMemory: 1`, `PAGE_EXECUTE_READWRITE`, and initial bytes `4D 5A`.',
        question: 'What does `4D 5A` inside an unbacked private RWX VAD region strongly indicate?',
        options: [
          'Reflective PE/DLL injection loaded directly into anonymous memory without disk backing',
          'A standard TLS 1.3 handshake frame',
          'A valid Windows Defender signature update',
          'Normal swap file compression',
        ],
        correctIndex: 0,
        explanation: '4D 5A ("MZ") is the DOS/PE executable magic header; finding it inside private RWX unbacked memory is a hallmark indicator of reflective injection.',
        domain: 'Memory Forensics',
      },
      {
        id: 'dfir-q2',
        scenario: 'Ransomware begins encrypting an SMB file share at 08:05 UTC.',
        question: 'What is the highest-priority immediate containment action on the originating host?',
        options: [
          'Network-isolate the host via EDR/firewall and disable the compromised user/computer account',
          'Immediately wipe and reimage the disk before collecting logs or RAM',
          'Email all employees asking them to unplug Ethernet cables',
          'Reboot the domain controller',
        ],
        correctIndex: 0,
        explanation: 'EDR network containment halts SMB spread in seconds while preserving forensic RAM and disk artifacts for root-cause investigation.',
        domain: 'Incident Containment',
      },
      {
        id: 'dfir-q3',
        scenario: 'Attackers used `timestomp` to alter `$STANDARD_INFORMATION` timestamps on a backdoor DLL.',
        question: 'Which NTFS attribute inside `$MFT` retains the unmodified original file creation timestamp?',
        options: [
          '$FILE_NAME attribute in $MFT',
          'HTTP Last-Modified header',
          'BIOS CMOS clock',
          'ARP table cache',
        ],
        correctIndex: 0,
        explanation: 'User-mode tools modify `$STANDARD_INFORMATION`, whereas `$FILE_NAME` is updated only by the kernel NTFS driver during file creation/moves.',
        domain: 'Disk & NTFS Forensics',
      },
      {
        id: 'dfir-q4',
        scenario: 'Responders need to verify whether an attacker established persistence via scheduled tasks or WMI.',
        question: 'Which Sysmon Event IDs record WMI EventFilter/Consumer persistence creation?',
        options: [
          'Sysmon Event IDs 19, 20, and 21',
          'Sysmon Event ID 3 only',
          'DNS Event ID 22 only',
          'DHCP Lease ID 50',
        ],
        correctIndex: 0,
        explanation: 'Sysmon 19 (WmiEventFilter), 20 (WmiEventConsumer), and 21 (WmiEventConsumerToFilter) capture fileless WMI persistence.',
        domain: 'Persistence Hunting',
      },
      {
        id: 'dfir-q5',
        scenario: 'An enterprise team needs a deterministic timeline across 400 servers within 15 minutes.',
        question: 'Which artifact collection strategy gathers triage evidence fastest without imaging full 2 TB disks?',
        options: [
          'Targeted triage acquisition ($MFT, Event Logs, Registry hives, Prefetch) via Velociraptor or KAPE',
          'Full bit-by-bit dd disk cloning over corporate Wi-Fi',
          'Manual SSH screenshot capture of top output',
          'Disabling SIEM log ingestion',
        ],
        correctIndex: 0,
        explanation: 'Targeted triage collects high-value forensic artifacts (~100–300 MB per host) in seconds rather than hours.',
        domain: 'Enterprise Triage',
      },
    ],
  },
];

export const SYSTEMS_SKILL_PATH: SkillPath = {
  id: 'path-systems-ad-dfir',
  title: 'Systems Memory, Enterprise Identity & DFIR',
  role: 'Principal Systems & Incident Security Engineer',
  description:
    'Combine C++20 & Rust memory-safe systems engineering with Active Directory Kerberos defense and volatile memory DFIR.',
  estimatedHours: 44.5,
  courseIds: [
    'rust-cpp-systems-security',
    'ad-kerberos-identity',
    'dfir-memory-ransomware',
  ],
  focusAreas: ['Rust & C++20 Memory', 'Kerberos & AD Tiering', 'Volatility 3 & DFIR'],
};

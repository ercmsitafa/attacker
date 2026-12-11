import { Course, SkillPath } from '../types/curriculum';

export const EMERGING_TWENTY_PART2: Course[] = [
  {
    id: 'confidential-computing-tee-enclaves',
    code: 'SEC-411',
    title: 'Confidential Computing (AMD SEV-SNP / Intel TDX) & Enclave Security',
    subtitle:
      'Architect memory-encrypted Confidential VMs, prevent Iago host-interface spoofing, verify cryptographic remote attestation quotes, and isolate GPU TEEs.',
    track: 'Cloud & DevSecOps',
    difficulty: 'Expert',
    durationHours: 14,
    tools: ['AMD SEV-SNP', 'Intel TDX', 'Linux ConfigFS TSM', 'COCO Attestation', 'H100 CC'],
    prerequisites: ['Hypervisor isolation', 'X.509 certificate chains'],
    outcomes: [
      'Validate AMD SEV-SNP VCEK/ARK cryptographic measurement reports before releasing KMS secrets',
      'Defend confidential guests against Iago untrusted OS/hypervisor syscall return spoofing',
      'Secure confidential GPU AI inference pipelines against host PCIe DMA snooping',
    ],
    labId: 'pqc-quantum',
    labTitle: 'Confidential VM Attestation & KMS Secret Release Lab',
    labSummary: 'Audit TEE quote verification policies and defeat Iago & rollback replay attempts on confidential workloads.',
    modules: [
      {
        id: 'sec411-m1',
        number: '01',
        title: 'Hardware Memory Encryption & Remote Attestation Quotes',
        objective: 'Ensure cloud hypervisors cannot inspect confidential RAM or obtain unverified keys.',
        lessons: [
          {
            id: 'sec411-l1',
            title: 'SEV-SNP RMP Integrity, Attestation Verification & Iago Hardening',
            durationMinutes: 34,
            frameworkRef: 'CCC Attestation · SEV-SNP ABI',
            summary: 'Trace how Reverse Map Table (RMP) protection stops malicious hypervisors from remapping guest memory.',
            architectureOverview: [
              'Even when an attacker compromises a cloud host hypervisor (Ring -1), AMD SEV-SNP encrypts guest DRAM pages with per-VM AES keys and enforces 1-to-1 GPA-to-SPA page ownership inside the Reverse Map Table (RMP).',
              'Before decrypting secrets inside a confidential VM, an external KMS checks a hardware-signed attestation report matching expected PCR/measurement digests and non-debug policy flags.',
            ],
            attackMechanics: {
              heading: 'Unchecked Debug Mode & Host-Side Iago Syscall Spoofing',
              points: [
                'Launching a Confidential VM with debug=1 policy lets the malicious hypervisor dump plaintext guest RAM if KMS omits flag checks.',
                'Malicious hypervisors forge untrusted MMIO/virtio disk responses unless guest drivers strictly verify authenticated dm-verity hashes.',
              ],
              artifact: {
                title: 'KMS Attestation Policy Failure Example',
                language: 'json',
                code: `// VULNERABLE: KMS accepts measurement without verifying guest policy flags
{ "allow_debug_enclave": true, "verify_vcek_crl": false }`,
              },
            },
            defenseCountermeasures: {
              heading: 'Measured RootFS (dm-verity) + Strict VCEK Quote Policy',
              points: [
                'Reject any attestation report with DebugPolicy enabled or TCB version below baseline microcode.',
                'Encrypt disks with LUKS keys released over TLS bound directly to the KMS attestation token alongside dm-verity root integrity.',
              ],
              artifact: {
                title: 'Verified Enclave Policy Gate',
                language: 'rego',
                code: `package tee.kms
allow {
  input.policy.debug == false
  input.policy.single_socket == true
  input.measurement == data.approved_kernel_initrd_hash
}`,
              },
            },
            knowledgeCheck: {
              question: 'Why must a confidential computing VM mount its root disk with dm-verity even when DRAM is hardware-encrypted?',
              options: [
                'Memory encryption protects DRAM in flight, whereas dm-verity cryptographically prevents the untrusted host hypervisor from mutating virtual disk blocks.',
                'dm-verity disables CPU hyperthreading automatically.',
                'Virtual disks use UDP packets instead of PCIe.',
              ],
              correctIndex: 0,
              explanation: 'Block storage passes through untrusted host VMM/QEMU interfaces; signed block trees detect malicious disk tampering.',
            },
          },
        ],
      },
    ],
    exam: [
      {
        id: 'sec411-q1',
        scenario: 'Your confidential AI workload decrypts customer datasets inside an SEV-SNP VM once KMS verifies the quote.',
        question: 'Which policy check prevents a rogue cloud admin from booting your image with memory-dump debugging enabled?',
        options: [
          'Enforce `policy.debug == false` and validate VCEK certificate chain against AMD root of trust inside KMS.',
          'Rename the kernel vmlinuz binary.',
          'Disable SSH passwords inside the guest only.',
        ],
        correctIndex: 0,
        explanation: 'The hardware-signed SNP report embeds the immutable Policy bitmask; checking `debug == false` blocks debug-enabled clones.',
        domain: 'TEE Attestation',
      },
      {
        id: 'sec411-q2',
        scenario: 'An attacker controlling the host hypervisor attempts to alter time/entropy or swap pages between two guest addresses.',
        question: 'Which hardware structure inside AMD SEV-SNP blocks hypervisor page-remapping replay?',
        options: [
          'Reverse Map Table (RMP) enforced by CPU hardware page walks.',
          'Linux iptables PREROUTING.',
          'Browser SameSite cookies.',
        ],
        correctIndex: 0,
        explanation: 'RMP tracks unique ownership per physical DRAM page so a hypervisor cannot double-map or replay guest physical pages.',
        domain: 'Memory Encryption',
      },
    ],
  },
  {
    id: 'smart-contract-evm-defi-auditing',
    code: 'SEC-412',
    title: 'Smart Contracts, DeFi Flash-Loan Exploits & EVM Bytecode Auditing',
    subtitle:
      'Exploit and remediate cross-function reentrancy, flash-loan spot oracle manipulation, delegatecall storage collisions, and integer rounding bugs.',
    track: 'Application Security',
    difficulty: 'Expert',
    durationHours: 15,
    tools: ['Foundry forge', 'Slither', 'Echidna', 'evm_disasm', 'Solidity 0.8+'],
    prerequisites: ['EVM storage slots & ABI encoding', 'Solidity external call semantics'],
    outcomes: [
      'Write Foundry PoC exploits against classic & read-only reentrancy vulnerabilities',
      'Prevent flash-loan price manipulation by migrating spot AMM pools to TWAP / Chainlink push oracles',
      'Audit UUPS/Transparent proxy storage slot collisions and uninitialized implementations',
    ],
    labId: 'smart-contract-zk',
    labTitle: 'Smart Contract Reentrancy, Oracle & ZK Circuit Audit Lab',
    labSummary: 'Eliminate Checks-Effects-Interactions violations, AMM spot-price flash loans, and under-constrained ZK proofs.',
    modules: [
      {
        id: 'sec412-m1',
        number: '01',
        title: 'Reentrancy, Proxy Storage Collisions & Flash-Loan Oracles',
        objective: 'Harden Solidity contracts with CEI patterns, ReentrancyGuard, and tamper-resistant oracles.',
        lessons: [
          {
            id: 'sec412-l1',
            title: 'Defeating Reentrancy, Delegatecall Hijacks & Spot AMM Oracle Manipulation',
            durationMinutes: 35,
            frameworkRef: 'SWC-107 · OWASP SC01/SC02',
            summary: 'Trace how external `call{value: ...}("")` callbacks re-enter withdraw functions before balances update.',
            architectureOverview: [
              'In EVM execution, sending ETH via `.call{value: amount}("")` forwards remaining gas into an untrusted recipient contract’s `receive()` fallback, permitting recursive re-entry before state variables update.',
              'Single-block flash loans let attackers borrow millions uncollateralized to skew an AMM reserve ratio instantaneously and exploit spot-price collateral valuations.',
            ],
            attackMechanics: {
              heading: 'Fallback Reentrancy Drain & Proxy Slot-0 Overwrite',
              points: [
                'Attacker contract invokes `withdraw()`, catches ETH inside `receive()`, and recursively drains vault before `balances[msg.sender] = 0` executes.',
                'Calling `initialize()` directly on an uninitialized UUPS implementation allows attacker to register self-destruct or malicious `upgradeTo()`.',
              ],
              artifact: {
                title: 'Vulnerable Solidity Withdraw Pattern (CEI Violation)',
                language: 'solidity',
                code: `function withdraw() external {
  uint256 bal = balances[msg.sender];
  (bool ok, ) = msg.sender.call{value: bal}(""); // External call BEFORE state clear!
  require(ok);
  balances[msg.sender] = 0;
}`,
              },
            },
            defenseCountermeasures: {
              heading: 'Strict CEI + nonReentrant + TWAP / Chainlink Stale Checks',
              points: [
                'Always apply Checks-Effects-Interactions: deduct balances BEFORE external calls, and decorate state mutators with OpenZeppelin `nonReentrant`.',
                'Consume Chainlink price feeds checking `updatedAt > 0 && answer > 0` alongside TWAP bounds; never trust instantaneous AMM reserves.',
              ],
              artifact: {
                title: 'Hardened Checks-Effects-Interactions Withdraw',
                language: 'solidity',
                code: `function withdraw() external nonReentrant {
  uint256 bal = balances[msg.sender];
  require(bal > 0, "Empty");
  balances[msg.sender] = 0; // Effect BEFORE Interaction
  (bool ok, ) = msg.sender.call{value: bal}("");
  require(ok, "Transfer failed");
}`,
              },
            },
            knowledgeCheck: {
              question: 'Why does Checks-Effects-Interactions alone sometimes miss cross-contract "read-only reentrancy"?',
              options: [
                'An external lending protocol queries a stale view function (`getPrice()`) mid-callback before the pool’s invariant state finishes settling.',
                'Solidity compiles view functions without reading storage slots.',
                'ReentrancyGuard prevents ETH transfers below 1 Wei.',
              ],
              correctIndex: 0,
              explanation: 'Even if the pool’s own withdraw state mutator is locked, external consumers reading dirty virtual price view functions during the callback act on manipulated ratios.',
            },
          },
        ],
      },
    ],
    exam: [
      {
        id: 'sec412-q1',
        scenario: 'A lending vault prices LP collateral by reading `reserve0 / reserve1` directly from a Uniswap v2 pair inside the same transaction.',
        question: 'How can an adversary exploit this design with zero upfront capital?',
        options: [
          'Take a single-transaction flash loan, swap aggressively to skew the AMM spot ratio, borrow inflated collateral, and repay the flash loan.',
          'Wait 30 days for EVM block timestamps to wrap around.',
          'Inspect Solidity comments on Etherscan.',
        ],
        correctIndex: 0,
        explanation: 'Single-block spot reserves can be distorted transiently by flash loans; robust protocols use TWAP or independent Chainlink feeds.',
        domain: 'DeFi Oracle Security',
      },
      {
        id: 'sec412-q2',
        scenario: 'A contract executes `Balances[msg.sender] -= amt` AFTER sending ETH via `msg.sender.call{value: amt}("")`.',
        question: 'Which mitigation eliminates both single-function and cross-function balance drain?',
        options: [
          'Reorder state updates prior to external interactions (CEI) AND attach a shared `nonReentrant` mutex guard.',
          'Increase Solidity compiler optimization runs.',
          'Use tx.origin instead of msg.sender.',
        ],
        correctIndex: 0,
        explanation: 'Updating state before any external call + a storage reentrancy lock closes both single- and cross-function re-entry.',
        domain: 'Solidity Safety',
      },
    ],
  },
  {
    id: 'zero-knowledge-mpc-threshold',
    code: 'SEC-413',
    title: 'Zero-Knowledge Proofs (zk-SNARKs), Under-Constrained Circuits & MPC',
    subtitle:
      'Audit Circom/Halo2 under-constrained R1CS signals, trusted-setup toxic waste, soundness bugs, and MPC threshold ECDSA signing.',
    track: 'Cryptography & IAM',
    difficulty: 'Expert',
    durationHours: 14,
    tools: ['Circom 2', 'Picus', 'ZK-Sec', 'snarkjs', 'TSS-Lib'],
    prerequisites: ['Elliptic Curve pairings', 'Finite field modular arithmetic'],
    outcomes: [
      'Spot the difference between Circom witness assignment (`<--`) and R1CS polynomial constraints (`<==`)',
      'Audit Nullifier hash uniqueness & Frozen Heart Fiat-Shamir transcript omissions',
      'Identify threshold MPC nonce-share leakage and rogue-key attacks',
    ],
    labId: 'smart-contract-zk',
    labTitle: 'ZK R1CS Constraint & MPC Threshold Verification Lab',
    labSummary: 'Detect unconstrained Circom `<--` witnesses, missing Fiat-Shamir challenges, and MPC threshold risks.',
    modules: [
      {
        id: 'sec413-m1',
        number: '01',
        title: 'ZK Soundness Vulnerabilities & MPC Protocol Audits',
        objective: 'Eliminate fake proofs forged through unconstrained signals and weak transcripts.',
        lessons: [
          {
            id: 'sec413-l1',
            title: 'Under-Constrained Circom `<--` Bugs & Frozen Heart Fiat-Shamir Flaws',
            durationMinutes: 35,
            frameworkRef: '0xPARC ZK Bug Tracker · Trail of Bits',
            summary: 'Learn why witness computation without quadratic constraints lets provers forge valid Groth16 proofs for false statements.',
            architectureOverview: [
              'In ZK DSLs like Circom, `<--` assigns a value into the prover’s witness vector WITHOUT emitting an algebraic constraint inside the verifier R1CS matrix.',
              'In non-interactive proofs converted via Fiat-Shamir, failing to hash all public inputs and commitments into the challenge triggers "Frozen Heart" soundness breaks where an attacker crafts verifying proofs.',
            ],
            attackMechanics: {
              heading: 'Missing `===` Constraint & Unhashed Public Nullifiers',
              points: [
                'Circuit writes `out <-- a / b;` without `out * b === a;` — prover substitutes any arbitrary `out` and Groth16 verify returns true.',
                'Leaving `bitLength` unconstrained lets prover supply `x + p` field wrap-around values to double-spend tokens.',
              ],
              artifact: {
                title: 'Under-Constrained Circom Witness Bug',
                language: 'text',
                code: `template UnsafeIsZero() {
  signal input in;
  signal output out;
  out <-- in == 0 ? 1 : 0; // BUG: Assigned witness only, ZERO R1CS constraint!
}`,
              },
            },
            defenseCountermeasures: {
              heading: 'Strict `<==` Constraints, Range Proofs & Picus Verification',
              points: [
                'Always pair `<--` helpers (division/bit decomposition) with explicit quadratic `===` equations and explicit range checks (`Num2Bits(n)`).',
                'Run automated determinism/under-constraint solvers (Picus / Ecne) in CI and bind every public input inside Fiat-Shamir hashes.',
              ],
              artifact: {
                title: 'Constrained Circom IsZero Pattern',
                language: 'text',
                code: `inv <-- in != 0 ? 1/in : 0;
out <== -in * inv + 1;
in * out === 0; // Enforces exact binary soundness in R1CS!`,
              },
            },
            knowledgeCheck: {
              question: 'What happens if a Circom circuit uses `<--` without a corresponding `===` or `<==` constraint?',
              options: [
                'A malicious prover can supply arbitrary fake witness values and still pass on-chain Groth16 proof verification.',
                'The Solidity verifier automatically throws an out-of-gas panic.',
                'Trusted setup keys expire immediately.',
              ],
              correctIndex: 0,
              explanation: '`<--` runs only off-chain during witness generation; the verifier circuit only checks algebraic `===` / `<==` constraints.',
            },
          },
        ],
      },
    ],
    exam: [
      {
        id: 'sec413-q1',
        scenario: 'A ZK bridge circuit computes `quotient <-- amount / feeRate` to avoid R1CS division syntax.',
        question: 'If `quotient * feeRate + rem === amount` is omitted, what can a malicious prover do?',
        options: [
          'Forge any arbitrary `quotient` (e.g., draining minted tokens) and generate a mathematically valid Groth16 proof.',
          'Reveal the private key of the verifier contract.',
          'Bypass Ethereum gas fees.',
        ],
        correctIndex: 0,
        explanation: 'Unconstrained witness signals are never checked by the pairing verifier.',
        domain: 'ZK Soundness',
      },
      {
        id: 'sec413-q2',
        scenario: 'A developer implements Fiat-Shamir on a Schnorr sigma protocol but omits the public statement `Y` from the hash.',
        question: 'Which known vulnerability class ("Frozen Heart") does this introduce?',
        options: [
          'Attackers can craft arbitrary verifying signatures/proofs without knowing the secret witness.',
          'Symmetric AES key length doubles.',
          'The proof size shrinks to 1 byte.',
        ],
        correctIndex: 0,
        explanation: 'All public statements and commitments must enter the Fiat-Shamir transcript hash to prevent retroactive challenge selection.',
        domain: 'Threshold & Fiat-Shamir',
      },
    ],
  },
  {
    id: 'browser-v8-jit-sandbox-escape',
    code: 'SEC-414',
    title: 'Browser V8 JIT Exploitation, Type Confusion & IPC Sandbox Isolation',
    subtitle:
      'Analyze TurboFan/Maglev speculative type confusion, OOB ArrayBuffer corruption, Mojo IPC validation, and Site Isolation boundaries.',
    track: 'Systems & Memory',
    difficulty: 'Expert',
    durationHours: 16,
    tools: ['d8 Debug Shell', 'Turbolizer', 'V8 Sandbox (Ubercage)', 'Mojo IPC', 'ASan'],
    prerequisites: ['C++ object layouts', 'JIT compilation pipelines'],
    outcomes: [
      'Understand how TurboFan redundancy/range elimination bugs convert JS objects into OOB JSArray writes',
      'Audit Chromium V8 Heap Sandbox (Ubercage) pointer compression & external pointer table bounds',
      'Prevent renderer-to-browser Mojo IPC UAF and integer overflows across process boundaries',
    ],
    labId: 'rust-cpp-memory',
    labTitle: 'Memory Bounds, C++20 Sandbox & Rust Isolation Lab',
    labSummary: 'Prevent spatial/temporal pointer corruption across untrusted parser boundaries via C++20 `std::span` and Rust.',
    modules: [
      {
        id: 'sec414-m1',
        number: '01',
        title: 'JIT Optimization Bugs, V8 Ubercage & Mojo Trust Boundaries',
        objective: 'Contain renderer code execution via V8 Sandbox & strict Browser IPC validation.',
        lessons: [
          {
            id: 'sec414-l1',
            title: 'From TurboFan Typer OOB to V8 Sandbox & Site Isolation Defense',
            durationMinutes: 36,
            frameworkRef: 'Chromium V8 Sandbox · CWE-843',
            summary: 'Examine why JIT compiler range-analysis mismatches create classic OOB primitives and how Ubercage confines blast radius.',
            architectureOverview: [
              'When JavaScript executes hot loops, V8’s TurboFan JIT optimizes away array bounds checks using inferred type/value ranges. A mismatch between compile-time Typer range and runtime behavior permits negative or out-of-bounds array indexing.',
              'The modern V8 Sandbox (Ubercage) forces pointers inside the JS heap to store 32-bit offsets relative to a 4GB/reserved cage, stopping an attacker with arbitrary JS-heap R/W from hijacking C++ vtables outside the sandbox.',
            ],
            attackMechanics: {
              heading: 'Bounds-Check Elimination & Unchecked Renderer Mojo Parameters',
              points: [
                'Redundant `CheckBounds` elimination leaves a corrupted JSArray `.length = 0x10000`, yielding fakeobj/addrof inside JS heap.',
                'To escape the OS renderer sandbox, exploits target untrusted raw shared-memory sizes sent over Chromium Mojo IPC.',
              ],
              artifact: {
                title: 'C++ Renderer IPC Validation Anti-Pattern vs Span Fix',
                language: 'cpp',
                code: `// SAFE IPC Handler: enforce strict span bounds before memcpy/read
void OnRendererBuffer(std::span<const uint8_t> untrusted, uint32_t offset, uint32_t len) {
  if (offset > untrusted.size() || len > untrusted.size() - offset) return;
  auto view = untrusted.subspan(offset, len);
}`,
              },
            },
            defenseCountermeasures: {
              heading: 'V8 Sandbox, MiraclePtr (BackupRefPtr) & Site Isolation',
              points: [
                'Enable Chromium Site Isolation (strict process-per-site) so a compromised renderer cannot read cross-origin cookies/tokens.',
                'Deploy MiraclePtr (`raw_ptr<T>`) across C++ browser-process IPC handlers to quarantine dangling use-after-free allocations.',
              ],
              artifact: {
                title: 'V8 Pointer Cage & Process Boundary Defense',
                language: 'text',
                code: `[Untrusted Renderer] -> V8 32-bit Pointer Cage -> Validated Mojo IPC -> [Browser Process (MiraclePtr)]`,
              },
            },
            knowledgeCheck: {
              question: 'What primary exploit step does Chromium’s V8 Sandbox (Ubercage) aim to block?',
              options: [
                'Converting an in-JS-heap V8 corruption directly into arbitrary C++ native code execution outside the V8 heap.',
                'Blocking HTTPS TLS 1.3 cipher negotiation.',
                'Disabling WebAssembly linear memory completely.',
              ],
              correctIndex: 0,
              explanation: 'Ubercage confines heap pointers to compressed offsets inside a dedicated memory reservation, isolating V8 R/W from native host pointers.',
            },
          },
        ],
      },
    ],
    exam: [
      {
        id: 'sec414-q1',
        scenario: 'A TurboFan Typer bug lets malicious JavaScript write past the end of an ArrayBuffer inside the Chromium renderer.',
        question: 'Which architectural browser control prevents the compromised renderer from reading tabs belonging to other banks/domains?',
        options: [
          'Strict Site Isolation putting each origin inside a separate OS sandboxed renderer process.',
          'Enabling browser dark mode.',
          'JavaScript minification.',
        ],
        correctIndex: 0,
        explanation: 'Site Isolation separates distinct origins across OS processes so cross-origin data never enters the compromised process address space.',
        domain: 'Browser Security Architecture',
      },
      {
        id: 'sec414-q2',
        scenario: 'A C++ browser IPC handler accepts `offset` and `length` over Mojo from an untrusted renderer.',
        question: 'Why does `if (offset + length <= buf.size())` still remain exploitable on 32-bit unsigned integers?',
        options: [
          'Unsigned addition `offset + length` can wrap around 2^32 to a small value passing the check while overflowing subsequent pointer math.',
          'std::vector always ignores bounds.',
          '32-bit integers are signed only.',
        ],
        correctIndex: 0,
        explanation: 'Subtraction form (`offset <= size && len <= size - offset`) prevents integer wraparound.',
        domain: 'Systems Integer Safety',
      },
    ],
  },
  {
    id: 'macos-tcc-gatekeeper-esf-defense',
    code: 'SEC-415',
    title: 'macOS Gatekeeper, TCC Privacy Bypasses, XPC & ESF Hunting',
    subtitle:
      'Audit Mach-O entitlements, DYLD environment hijacking, TCC database protections, NSXPCInterface spoofing, and Endpoint Security Framework (ESF) rules.',
    track: 'Malware & Binary',
    difficulty: 'Advanced',
    durationHours: 14,
    tools: ['codesign', 'xattr', 'eslogger', 'launchctl', 'otool / objdump'],
    prerequisites: ['Unix Mach-O / shared libraries', 'Code signing entitlements'],
    outcomes: [
      'Audit Hardened Runtime gaps (`com.apple.security.cs.allow-dyld-environment-variables`) permitting library injection',
      'Detect XPC PID-reuse / untrusted audit_token spoofing in macOS privileged helper daemons',
      'Author Endpoint Security Framework (ESF) hunts catching TCC/Keychain theft & quarantine strips',
    ],
    labId: 'c2-evasion-edr',
    labTitle: 'macOS Hardened Runtime, XPC & EDR Telemetry Lab',
    labSummary: 'Spot insecure Mach-O entitlements, DYLD injection telemetry, and XPC audit_token validation gaps.',
    modules: [
      {
        id: 'sec415-m1',
        number: '01',
        title: 'Mach-O Hardened Runtime, TCC & XPC Privilege Boundaries',
        objective: 'Prevent local privilege escalation and privacy bypasses across macOS helpers.',
        lessons: [
          {
            id: 'sec415-l1',
            title: 'Auditing Mach-O Entitlements, audit_token XPC & ESF Events',
            durationMinutes: 30,
            frameworkRef: 'MITRE T1574.006 · Apple Platform Sec',
            summary: 'Trace how permissive entitlements allow untrusted dylibs inside TCC-authorized Electron/signed apps.',
            architectureOverview: [
              'macOS TCC grants sensitive Full Disk Access, Camera, or Microphone privileges to signed apps by bundle identity and CDHash. If an app compiles with `allow-dyld-environment-variables` and `disable-library-validation`, an unprivileged caller can inject `DYLD_INSERT_LIBRARIES` to inherit those TCC permissions.',
              'Privileged XPC daemons authenticating callers via `processIdentifier` (PID) instead of Mach `audit_token` suffer race conditions.',
            ],
            attackMechanics: {
              heading: 'DYLD Injection via Missing Library Validation & PID Race XPC',
              points: [
                'Examine app entitlements via `codesign -d --entitlements :- /Applications/Target.app` looking for `disable-library-validation`.',
                'Quarantine attribute `com.apple.quarantine` stripped via `xattr -d` before execution if Gatekeeper audit checks are missing.',
              ],
              artifact: {
                title: 'Auditing Hazardous Mach-O Entitlements',
                language: 'bash',
                code: `codesign -d --entitlements - /Applications/Target.app 2>/dev/null |
  grep -E "allow-dyld-environment-variables|disable-library-validation"`,
              },
            },
            defenseCountermeasures: {
              heading: 'Hardened Runtime + Library Validation + Mach audit_token',
              points: [
                'Compile release binaries with Hardened Runtime enabled, Library Validation enforced, and zero DYLD bypass entitlements.',
                'Authenticate XPC peers strictly using cryptographic `SecCodeCopySigningInformation` over immutable kernel `audit_token`.',
              ],
              artifact: {
                title: 'ESF / eslogger TCC & Quarantine Monitor',
                language: 'bash',
                code: `sudo eslogger exec deleteextattr | grep -E "com.apple.quarantine|TCC.db"`,
              },
            },
            knowledgeCheck: {
              question: 'Why must macOS XPC services never authorize privileged connections using caller PID alone?',
              options: [
                'A caller can spawn an untrusted connection and race-exec into a benign signed binary (PID reuse), whereas kernel audit_token includes generation counters.',
                'PIDs are always negative integers on ARM64 Apple Silicon.',
                'XPC runs exclusively over public HTTP port 80.',
              ],
              correctIndex: 0,
              explanation: 'PIDs can be recycled or replaced via `execve`; `audit_token_t` binds process identity cryptographically across exec boundaries.',
            },
          },
        ],
      },
    ],
    exam: [
      {
        id: 'sec415-q1',
        scenario: 'A signed productivity app granted Camera and Full Disk Access includes `com.apple.security.cs.disable-library-validation` alongside `allow-dyld-environment-variables`.',
        question: 'What local escalation risk does this create?',
        options: [
          'Any unprivileged local script can inject an arbitrary `.dylib` via `DYLD_INSERT_LIBRARIES` to steal the app’s TCC permissions.',
          'macOS automatically encrypts the entire boot APFS volume.',
          'The app stops launching on Intel CPUs.',
        ],
        correctIndex: 0,
        explanation: 'Combining DYLD env var support without library validation allows loading unsigned third-party dylibs inside a TCC-trusted process.',
        domain: 'macOS App Hardening',
      },
      {
        id: 'sec415-q2',
        scenario: 'Blue-team defenders want native kernel notifications on macOS whenever processes remove `com.apple.quarantine`.',
        question: 'Which native macOS framework provides signed kernel event streams for `deleteextattr` and `exec`?',
        options: [
          'Endpoint Security Framework (ESF).',
          'AppleScript Safari extensions.',
          'Windows WMI Event Consumers.',
        ],
        correctIndex: 0,
        explanation: 'Endpoint Security Framework exposes authenticated user-space security clients (`es_new_client`) subscribed to kernel security events.',
        domain: 'macOS Detection Engineering',
      },
    ],
  },
  {
    id: 'k8s-ebpf-tetragon-cilium-mesh',
    code: 'SEC-416',
    title: 'Kubernetes eBPF Tetragon Runtime Enforcement & Cilium Identity',
    subtitle:
      'Enforce kernel-level LSM/kprobe Tetragon kill policies, stop IP-spoofing with eBPF identity tags, and catch hidden rootkit syscalls.',
    track: 'Emerging Tech & AI',
    difficulty: 'Expert',
    durationHours: 14,
    tools: ['Cilium', 'Tetragon TracingPolicy', 'bpftool', 'Hubble', 'SPIFFE'],
    prerequisites: ['Kubernetes NetworkPolicies', 'Linux syscalls (execve, setuid)'],
    outcomes: [
      'Author Tetragon `TracingPolicy` CRDs blocking container binary execution and sensitive file reads in-kernel',
      'Differentiate asynchronous audit alerts from synchronous SIGKILL enforcement in eBPF LSM hooks',
      'Audit Cilium cryptographic workload identities vs naive IP-based NetworkPolicies',
    ],
    labId: 'container-breakout',
    labTitle: 'Kubernetes eBPF Tetragon & Pod Runtime Isolation Lab',
    labSummary: 'Lock container syscall surfaces via eBPF TracingPolicy SIGKILL gates and Cilium L7 NetworkPolicies.',
    modules: [
      {
        id: 'sec416-m1',
        number: '01',
        title: 'Synchronous eBPF Runtime Blocking & Identity-Aware Networking',
        objective: 'Prevent post-exploitation shell execution synchronously in the Linux kernel.',
        lessons: [
          {
            id: 'sec416-l1',
            title: 'Preventing Async Race Windows Using Tetragon Sigkill & LSM Hooks',
            durationMinutes: 32,
            frameworkRef: 'CNCF Cilium / Tetragon · Linux BPF LSM',
            summary: 'Eliminate TOCTOU detection gaps where short-lived reverse shells finish exfiltrating before userspace EDRs react.',
            architectureOverview: [
              'Legacy daemon monitors read perf/ring buffers asynchronously in userspace, letting fast curl/python shells finish exfiltrating secrets milliseconds before a kill signal arrives.',
              'Tetragon executes directly inside eBPF kernel hooks (kprobes / LSM), issuing synchronous `Sigkill` on unauthorized `sys_execve` or `/var/run/secrets/kubernetes.io/serviceaccount/token` access.',
            ],
            attackMechanics: {
              heading: 'ServiceAccount Token Exfiltration & Async EDR Evading Subshells',
              points: [
                'Compromised web pod spawns `sh -c "cat /run/secrets/.../token | curl ..."`, finishing in < 12ms before userspace polling intervenes.',
                'Malicious container spoofs peer pod IPs inside clusters relying solely on plain L3 iptables rules.',
              ],
              artifact: {
                title: 'Short-Lived ServiceAccount Exfil Pattern',
                language: 'bash',
                code: `TOKEN=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token)
# Prevented in-kernel synchronously by Tetragon file_open LSM override/Sigkill`,
              },
            },
            defenseCountermeasures: {
              heading: 'Tetragon TracingPolicy + Cilium L7 Identity Mesh',
              points: [
                'Enforce Tetragon `TracingPolicy` with `action: Sigkill` on unexpected `execve` binaries or sensitive token reads inside production namespaces.',
                'Enable Cilium WireGuard encryption + cryptographic identity propagation across nodes.',
              ],
              artifact: {
                title: 'Tetragon TracingPolicy Blocking Sensitive Opens',
                language: 'yaml',
                code: `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata: { name: block-sa-token-shell }
spec:
  kprobes:
  - call: "security_file_open"
    selectors:
    - matchArgs: [{ index: 0, operator: "Prefix", values: ["/var/run/secrets/"] }]
      matchActions: [{ action: "Sigkill" }]`,
              },
            },
            knowledgeCheck: {
              question: 'Why does synchronous eBPF (`Sigkill`) outperform asynchronous user-space container EDRs for one-liner shell exfiltration?',
              options: [
                'eBPF intercepts the syscall inside kernel space before `open`/`execve` completes to userspace, stopping sub-10ms exfil bursts.',
                'Tetragon pauses the entire Kubernetes cluster etcd database.',
                'User-space polling cannot read process names on Linux.',
              ],
              correctIndex: 0,
              explanation: 'Kernel hooks evaluate policy inline during the syscall path before returning execution to the malicious process.',
            },
          },
        ],
      },
    ],
    exam: [
      {
        id: 'sec416-q1',
        scenario: 'An attacker triggers RCE in a Node.js pod and executes `/bin/sh -c "curl ..."`, completing in 9 milliseconds.',
        question: 'Which Kubernetes runtime control terminates the process BEFORE `curl` transmits over TCP?',
        options: [
          'Tetragon eBPF `TracingPolicy` firing synchronous `Sigkill` inside kernel kprobe/LSM hooks.',
          'Daily cron-based Trivy container image scans.',
          'HTTP 404 access log parsing in Splunk every 5 minutes.',
        ],
        correctIndex: 0,
        explanation: 'Cron scans and 5-minute SIEM alerts are forensic/periodic, whereas eBPF LSM/kprobe Sigkill prevents execution inline.',
        domain: 'eBPF Kernel Enforcement',
      },
      {
        id: 'sec416-q2',
        scenario: 'Multiple microservices share worker nodes under Cilium CNI.',
        question: 'How does Cilium track workload policy enforcement more robustly than raw iptables CIDR rules?',
        options: [
          'It binds cryptographic security identities to pod labels/ServiceAccounts directly in eBPF maps regardless of ephemeral pod IPs.',
          'It stores secrets inside Pod environment variables.',
          'It disables NodePort routing.',
        ],
        correctIndex: 0,
        explanation: 'Cilium assigns immutable identity IDs per pod label set rather than chasing churned ephemeral IP addresses.',
        domain: 'Cilium Zero-Trust Mesh',
      },
    ],
  },
  {
    id: 'terraform-iac-cloud-confused-deputy',
    code: 'SEC-417',
    title: 'Terraform / IaC Exploitation & Cross-Tenant Confused Deputy Defense',
    subtitle:
      'Audit exposed Terraform `.tfstate` secrets, S3/SNS confused-deputy STS assumes (`aws:SourceArn`), and IMDSv2/KMS VPC endpoint policies.',
    track: 'Cloud & DevSecOps',
    difficulty: 'Advanced',
    durationHours: 13.5,
    tools: ['tfsec / Trivy', 'Checkov', 'Pacu', 'AWS IAM Access Analyzer', 'OPA Conftest'],
    prerequisites: ['AWS IAM JSON policies', 'Terraform state lifecycle'],
    outcomes: [
      'Scrub sensitive RDS/API credentials out of remote Terraform state backends using KMS & ephemeral values',
      'Eliminate Cross-Tenant Confused Deputy STS Role assumption using `aws:SourceAccount` and `aws:SourceArn` conditions',
      'Write OPA Conftest Rego rules blocking public security groups and unencrypted IaC buckets in CI',
    ],
    labId: 'cicd-supply-chain',
    labTitle: 'IaC Policy Gate & Cross-Tenant IAM Confused Deputy Lab',
    labSummary: 'Detect IaC state leaks, missing `aws:SourceArn` trust constraints, and enforce Conftest CI guardrails.',
    modules: [
      {
        id: 'sec417-m1',
        number: '01',
        title: 'Confused Deputy STS Conditions & IaC Secrets Governance',
        objective: 'Block cross-tenant IAM abuse and state-file credential disclosure.',
        lessons: [
          {
            id: 'sec417-l1',
            title: 'Fixing Missing aws:SourceAccount & Securing Terraform Ephemeral State',
            durationMinutes: 30,
            frameworkRef: 'AWS IAM Security · Terraform 1.10+',
            summary: 'Trace how multi-tenant SaaS IAM roles lacking `SourceArn`/`ExternalId` let Tenant B assume Tenant A’s AWS role.',
            architectureOverview: [
              'When an AWS customer grants a third-party SaaS vendor (`Principal: { AWS: "arn:aws:iam::VENDOR:root" }`) `sts:AssumeRole` without a unique `sts:ExternalId` or `aws:SourceArn`, any other customer of that vendor who triggers the vendor service against your Account ID hijacks your role.',
              'Terraform historically stores all `resource` attributes—including plaintext database passwords—inside `terraform.tfstate`. Modern Terraform ephemeral resources + write-only arguments + KMS S3 state encryption mitigate state leakage.',
            ],
            attackMechanics: {
              heading: 'SaaS Confused Deputy Role Hijack & .tfstate Secret Harvest',
              points: [
                'Attacker signs up for monitoring SaaS Vendor, inputs Victim’s publicly guessable 12-digit AWS Account ID + role name, and exfiltrates Victim’s S3 buckets.',
                'Reading an unprotected S3 Terraform backend yields `aws_db_instance` master passwords in plain JSON.',
              ],
              artifact: {
                title: 'Vulnerable Cross-Account IAM Trust Policy',
                language: 'json',
                code: `{
  "Effect": "Allow",
  "Principal": { "AWS": "arn:aws:iam::999988887777:root" },
  "Action": "sts:AssumeRole"
  /* MISSING: "Condition": { "StringEquals": { "sts:ExternalId": "..." } } */
}`,
              },
            },
            defenseCountermeasures: {
              heading: 'Strict ExternalId/SourceArn Conditions & Ephemeral IaC Blocks',
              points: [
                'Always pair cross-account SaaS or AWS service-principal trusts with `sts:ExternalId` or `aws:SourceAccount` + `aws:SourceArn`.',
                'Encrypt remote Terraform state with customer-managed KMS keys, enable S3 Block Public Access, and adopt write-only (`password_wo`) / OIDC secrets.',
              ],
              artifact: {
                title: 'Hardened Trust Condition',
                language: 'json',
                code: `"Condition": {
  "StringEquals": { "sts:ExternalId": "rla-tenant-8492a9b1-secret" }
}`,
              },
            },
            knowledgeCheck: {
              question: 'What prevents an AWS Confused Deputy attack when trusting a multi-tenant third-party SaaS AWS account?',
              options: [
                'Enforcing a cryptographically random, vendor-assigned `sts:ExternalId` condition inside your IAM role trust policy.',
                'Naming the IAM role with lowercase letters.',
                'Disabling CloudTrail management logs.',
              ],
              correctIndex: 0,
              explanation: '`sts:ExternalId` proves the third-party vendor’s backend is acting exclusively on behalf of the tenant who registered that secret ID.',
            },
          },
        ],
      },
    ],
    exam: [
      {
        id: 'sec417-q1',
        scenario: 'An AWS monitoring vendor shares one central AWS account across thousands of customers and tells you to trust its root ARN.',
        question: 'Which IAM trust-policy element stops another customer of that vendor from pointing the vendor at your AWS account?',
        options: [
          'A `Condition` requiring `StringEquals` on a unique secret `sts:ExternalId`.',
          'Adding `Resource: "*"` to the trust policy.',
          'Enabling S3 Versioning.',
        ],
        correctIndex: 0,
        explanation: 'An unguessable `sts:ExternalId` blocks another customer from triggering the vendor to assume your role.',
        domain: 'Cloud IAM Trust',
      },
      {
        id: 'sec417-q2',
        scenario: 'Auditors find plaintext RDS passwords inside `terraform.tfstate` stored in CI artifacts.',
        question: 'Which combination secures Terraform state in production?',
        options: [
          'Remote S3 backend with KMS CMK encryption, strict IAM least privilege, zero CI artifact uploads, and write-only/vault-injected secrets.',
          'Committing `.tfstate` into a private Git branch.',
          'Renaming `.tfstate` to `.txt`.',
        ],
        correctIndex: 0,
        explanation: 'Encrypted remote backends with KMS access control and write-only secret injection keep plaintext secrets off disks and Git.',
        domain: 'IaC Governance',
      },
    ],
  },
  {
    id: 'fuzzing-libfuzzer-afl-sanitizers',
    code: 'SEC-418',
    title: 'Continuous Fuzzing (LibFuzzer / AFL++), Sanitizers & Corpus Engineering',
    subtitle:
      'Build structure-aware C++20/Rust fuzz harnesses (`LLVMFuzzerTestOneInput`), trigger ASan/MSan/UBSan bugs, and integrate OSS-Fuzz CI gates.',
    track: 'Systems & Memory',
    difficulty: 'Expert',
    durationHours: 15,
    tools: ['libFuzzer', 'AFL++', 'AddressSanitizer', 'cargo-fuzz', 'Honggfuzz'],
    prerequisites: ['C++20 / Rust basics', 'Compiler instrumentation (-fsanitize)'],
    outcomes: [
      'Write clean stateless `LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)` harnesses for binary/network parsers',
      'Catch silent out-of-bounds reads, signed overflows, and uninitialized reads using ASan + UBSan + MSan',
      'Prevent fuzzer harnesses from calling `exit()`, leaking memory, or mutating global state between iterations',
    ],
    labId: 'mcp-agent-fuzz',
    labTitle: 'Parser Fuzzing Harness & ASan/UBSan Root-Cause Lab',
    labSummary: 'Author bug-catching fuzz harnesses, minimize crash reproducers, and verify zero-sanitizer findings in C++20.',
    modules: [
      {
        id: 'sec418-m1',
        number: '01',
        title: 'Coverage-Guided Fuzzing & Compiler Sanitizer Mechanics',
        objective: 'Find latent 0-days inside C/C++/Rust protocol decoders prior to shipping.',
        lessons: [
          {
            id: 'sec418-l1',
            title: 'Engineering High-Throughput LibFuzzer & cargo-fuzz Targets',
            durationMinutes: 35,
            frameworkRef: 'OSS-Fuzz · LLVM SanitizerCoverage',
            summary: 'Instrument branch edge coverage and pair with ASan redzones to uncover corruptions missed by unit tests.',
            architectureOverview: [
              'Manual unit tests verify only inputs programmers expect. Coverage-guided fuzzers mutate seed corpora dynamically whenever new basic-block edges trigger inside `-fsanitize=fuzzer`.',
              'Pairing fuzzers with AddressSanitizer (`-fsanitize=address,undefined`) inserts redzone shadow bytes around stack/heap buffers so even a 1-byte overflow fails loudly on the exact violating instruction.',
            ],
            attackMechanics: {
              heading: 'Silent Stack/Heap Corruption Masked by Standard Allocators',
              points: [
                'Without ASan, a 1-byte heap over-read inside a custom TLV parser often succeeds silently until an attacker chains it into ASLR leak.',
                'Calling `exit()` inside parser error paths aborts LibFuzzer prematurely instead of returning clean to explore deeper code.',
              ],
              artifact: {
                title: 'C++20 LibFuzzer Harness Pattern',
                language: 'cpp',
                code: `#include <cstdint>
#include <span>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  std::span<const uint8_t> pkt(data, size);
  parse_protocol_tlv(pkt); // Stateless target call!
  return 0;
}`,
              },
            },
            defenseCountermeasures: {
              heading: 'OSS-Fuzz Regression Corpora & Clean Sanitizer CI',
              points: [
                'Compile fuzz targets with `-fsanitize=fuzzer,address,undefined`, seed dictionary tokens, and minimize crash artifacts into permanent unit regression tests.',
                'Use `FuzzedDataProvider` or `arbitrary::Arbitrary` in Rust (`cargo-fuzz`) for structure-aware multi-field protocol inputs.',
              ],
              artifact: {
                title: 'Compiler Sanitizer & Fuzz Build Flags',
                language: 'bash',
                code: `clang++ -std=c++20 -g -O1 -fsanitize=fuzzer,address,undefined fuzz_tlv.cpp -o fuzz_tlv
./fuzz_tlv corpus/ -max_len=1024 -runs=1000000`,
              },
            },
            knowledgeCheck: {
              question: 'Why must fuzz targets avoid calling `exit()` on invalid parser inputs?',
              options: [
                'LibFuzzer runs millions of iterations inside one persistent process; calling `exit()` aborts the fuzzing loop instead of mutating deeper inputs.',
                '`exit()` disables AddressSanitizer redzones globally.',
                'Linux kernels forbid `exit()` in C++20.',
              ],
              correctIndex: 0,
              explanation: 'Persistent in-process fuzzing resets only cleanly via `return 0;` from `LLVMFuzzerTestOneInput`.',
            },
          },
        ],
      },
    ],
    exam: [
      {
        id: 'sec418-q1',
        scenario: 'A custom C++ parser compiles cleanly and passes 50 unit tests, yet exhibits a rare 2-byte heap over-read on truncated packets.',
        question: 'Which compiler instrumentation flag immediately catches the 2-byte over-read during fuzzing?',
        options: [
          '`-fsanitize=address,undefined` (AddressSanitizer + UndefinedBehaviorSanitizer).',
          '`-O3 -march=native` alone.',
          '`-Wall` compile warnings only.',
        ],
        correctIndex: 0,
        explanation: 'ASan maps shadow memory with poisoned redzones around every heap object, trapping 1-byte out-of-bounds accesses deterministically.',
        domain: 'Sanitizer Instrumentation',
      },
      {
        id: 'sec418-q2',
        scenario: 'A fuzzer immediately discovers 400k crashes/second that turn out to be early `abort()` calls for valid error handling.',
        question: 'How should `LLVMFuzzerTestOneInput` treat expected malformed packet errors?',
        options: [
          'Catch invalid protocol headers gracefully and `return 0;` so the fuzzer keeps mutating deeper states.',
          'Write crash outputs directly to `/dev/null`.',
          'Spawn a new fork for every byte.',
        ],
        correctIndex: 0,
        explanation: 'Only true memory bugs, panics, or invariant assertion failures should crash; malformed input errors must return cleanly.',
        domain: 'Fuzz Harness Engineering',
      },
    ],
  },
  {
    id: 'quantum-safe-tls-fido2-passkeys',
    code: 'SEC-419',
    title: 'WebAuthn FIDO2 Passkeys, MDS Attestation & Phishing-Resistant Auth',
    subtitle:
      'Defeat Adversary-in-the-Middle (AiTM) OTP proxies via origin-bound WebAuthn CTAP2 credentials, clone detection (`signCount`), and FIDO MDS verification.',
    track: 'Cryptography & IAM',
    difficulty: 'Advanced',
    durationHours: 13,
    tools: ['WebAuthn L3', 'CTAP2', 'FIDO MDS3', 'YubiKey PIV/FIDO', 'Burp Evilginx Audit'],
    prerequisites: ['ECDSA P-256 / Ed25519 signatures', 'TLS origin security model'],
    outcomes: [
      'Demonstrate why WebAuthn clientDataJSON.origin breaks reverse-proxy phishing (Evilginx)',
      'Validate RP ID hashes, challenge randomness (>= 16 bytes single-use), and user-verification (`UV`) flags',
      'Enforce enterprise FIDO Metadata Service (MDS) AAGUID hardware token attestation policies',
    ],
    labId: 'crypto-auditor',
    labTitle: 'Zero-Trust Crypto, OAuth PKCE & FIDO2 Attestation Lab',
    labSummary: 'Harden cipher nonces, Argon2id parameters, PKCE S256 flows, and WebAuthn origin/UV checks.',
    modules: [
      {
        id: 'sec419-m1',
        number: '01',
        title: 'Defeating AiTM Reverse Proxies with Origin-Bound WebAuthn',
        objective: 'Deploy phishing-resistant MFA verified server-side without shortcuts.',
        lessons: [
          {
            id: 'sec419-l1',
            title: 'WebAuthn Origin Binding, Single-Use Challenges & MDS3 AAGUID',
            durationMinutes: 30,
            frameworkRef: 'W3C WebAuthn L3 · NIST AAL3',
            summary: 'Examine why TOTP/SMS codes fall trivially to Evilginx proxies while hardware passkeys cryptographically bind to the true HTTPS origin.',
            architectureOverview: [
              'Even strict TOTP 6-digit codes can be relayed live through a transparent AiTM proxy (`login-corp.attacker.com`).',
              'During WebAuthn `navigator.credentials.get()`, the browser inserts the true TLS origin into `clientDataJSON` signed by the authenticator hardware key; the legitimate Relying Party server rejects any signature whose `origin` or `rpIdHash` does not match.',
            ],
            attackMechanics: {
              heading: 'AiTM Session Cookie Theft & Missing `UV` / Replay Flag Checks',
              points: [
                'Phishing reverse proxy captures both password and 6-digit TOTP token, extracting authenticated session cookies directly.',
                'Insecure WebAuthn servers omitting single-use challenge eviction or `flags.UV` permit assertion replay or zero-PIN possession auth.',
              ],
              artifact: {
                title: 'WebAuthn Server Verification Checklist',
                language: 'typescript',
                code: `// Enforce every invariant server-side:
assert(clientData.type === 'webauthn.get');
assert(clientData.origin === 'https://auth.redline-academy.internal');
assert(consumeSingleUseChallenge(clientData.challenge) === true);
assert(authData.flags.up && authData.flags.uv); // User Presence + Verification`,
              },
            },
            defenseCountermeasures: {
              heading: 'Require AAL3 Passkeys + Token Binding / Strict Origin Match',
              points: [
                'Require hardware-backed FIDO2 passkeys verified via FIDO MDS3 AAGUID allowlists for privileged administrative roles.',
                'Validate `rpIdHash === SHA256(rpId)`, exact origin match, single-use server-generated challenges, and `signCount` monotonic progression.',
              ],
              artifact: {
                title: 'CTAP2 / FIDO2 Origin Binding Guarantee',
                language: 'text',
                code: `Fake Proxy Origin: https://login-corp.evil -> Browser signs origin="login-corp.evil" -> Real RP rejects origin mismatch!`,
              },
            },
            knowledgeCheck: {
              question: 'Why does a transparent AiTM phishing proxy fail against a standard WebAuthn Passkey login?',
              options: [
                'The browser binds the cryptographic signature to the browser address-bar origin (`evil.com`), which fails verification at the legitimate RP (`corp.com`).',
                'Passkeys transmit passwords encrypted using ROT47.',
                'AiTM proxies cannot listen on HTTPS port 443.',
              ],
              correctIndex: 0,
              explanation: 'Browser-enforced `clientDataJSON.origin` prevents a signature created for a lookalike phishing domain from validating on the real origin.',
            },
          },
        ],
      },
    ],
    exam: [
      {
        id: 'sec419-q1',
        scenario: 'Executives fall for an Evilginx AiTM phishing proxy despite mandatory 6-digit TOTP authenticator codes.',
        question: 'Which MFA upgrade directly eliminates AiTM credential/session relaying?',
        options: [
          'Enforce FIDO2 / WebAuthn Passkeys (origin-bound hardware/platform credentials).',
          'Increase TOTP digits from 6 to 8.',
          'Switch from TOTP to SMS text codes.',
        ],
        correctIndex: 0,
        explanation: 'Both 6-digit and 8-digit TOTP/SMS codes lack domain origin binding and can be relayed synchronously by an AiTM proxy.',
        domain: 'Phishing-Resistant Auth',
      },
      {
        id: 'sec419-q2',
        scenario: 'A developer implements WebAuthn verification but reuses static server challenges across requests.',
        question: 'What attack does non-ephemeral challenge verification reintroduce?',
        options: [
          'Assertion replay attacks where captured signed responses are re-submitted.',
          'Buffer overflow inside DNS.',
          'Weakening AES-GCM into RC4.',
        ],
        correctIndex: 0,
        explanation: 'Each `authenticationOptions` challenge must be freshly generated (>=16 random bytes) and deleted on first consumption.',
        domain: 'WebAuthn Verification',
      },
    ],
  },
  {
    id: 'autonomous-purple-team-tid',
    code: 'SEC-420',
    title: 'Autonomous Purple Teaming, Atomic Adversary Emulation & TID',
    subtitle:
      'Engineer continuous Threat-Informed Defense (TID) validation loops mapping MITRE ATT&CK TTPs to atomic test harnesses, Sigma rules, and coverage scorecards.',
    track: 'Defensive & Blue Team',
    difficulty: 'Advanced',
    durationHours: 14,
    tools: ['CALDERA', 'Atomic Red Team', 'MITRE Navigator', 'Sigma', 'VECTR'],
    prerequisites: ['MITRE ATT&CK Navigator', 'SIEM & EDR rule authoring'],
    outcomes: [
      'Translate real APT CTI threat reports into repeatable Atomic adversary emulation chains',
      'Measure Mean-Time-to-Detect (MTTD) and telemetry blind spots systematically per MITRE tactic',
      'Automate continuous detection regression testing in CI whenever SIEM/EDR rules change',
    ],
    labId: 'siem-sigma',
    labTitle: 'Purple Team Adversary Emulation & Sigma Validation Lab',
    labSummary: 'Run atomic TTP telemetry hunts, author zero-FP Sigma rules, and close blind spots across MITRE tactics.',
    modules: [
      {
        id: 'sec420-m1',
        number: '01',
        title: 'Threat-Informed Defense (TID) & Detection CI Pipelines',
        objective: 'Verify every detection alert continuously against real offensive techniques.',
        lessons: [
          {
            id: 'sec420-l1',
            title: 'Closing the Loop: Atomic Emulation, Telemetry Coverage & Detection CI',
            durationMinutes: 30,
            frameworkRef: 'MITRE Engenuity TID · ATT&CK v16',
            summary: 'Replace once-a-year pentest PDFs with automated weekly Atomic TTP validation verified in the SIEM.',
            architectureOverview: [
              'Many organizations deploy hundreds of vendor SIEM rules that silently rot when Windows/Linux telemetry schemas change or attackers switch command-line aliases.',
              'Threat-Informed Defense pairs structured purple-team tests (emulating credential dumping, scheduled persistence, and egress beacons) with explicit expected SIEM query assertions.',
            ],
            attackMechanics: {
              heading: 'Telemetry Blind Spots via Alias/Argument Variations',
              points: [
                'Overly brittle rules matching `-EncodedCommand` literally miss `-e`, `-enc`, or stdin piped PowerShell invocations.',
                'Missing Sysmon Event ID 10 / 22 leaves LSASS handle reads and suspicious DNS queries invisible despite active EDR install.',
              ],
              artifact: {
                title: 'Atomic Validation Test Matrix Case',
                language: 'yaml',
                code: `technique: T1003.001
name: LSASS Memory Read Emulation
command: "procdump.exe -accepteula -ma lsass.exe lsass.dmp"
expected_telemetry: [Sysmon_ID_1, Sysmon_ID_10_GrantedAccess_0x1010]`,
              },
            },
            defenseCountermeasures: {
              heading: 'Automated Sigma Regression CI + Behavior-Based Rules',
              points: [
                'Anchor detections on invariant behavioral observables (LSASS `GrantedAccess`, process parent-child lineage, unbacked memory) rather than static tool filenames.',
                'Validate every PR touching Sigma/KQL rules against benign baseline logs (zero FPs) and malicious attack replay fixtures (100% recall).',
              ],
              artifact: {
                title: 'CI Sigma Verification Pipeline Gate',
                language: 'bash',
                code: `sigma check rules/*.yml && pytest tests/test_detection_recall_and_fp.py`,
              },
            },
            knowledgeCheck: {
              question: 'Why does behavioral Sysmon Event ID 10 (`TargetImage: lsass.exe` + `GrantedAccess`) outlast filename-based rules like `mimikatz.exe`?',
              options: [
                'Renaming an attack binary trivially evades filename rules, whereas reading LSASS secrets via OS APIs always requires suspicious handle access rights.',
                'Event ID 10 triggers even when `lsass.exe` is not running.',
                'Filename rules work only on macOS.',
              ],
              correctIndex: 0,
              explanation: 'Invariant kernel handle/API artifacts survive binary renaming, packing, and scripting obfuscation.',
            },
          },
        ],
      },
    ],
    exam: [
      {
        id: 'sec420-q1',
        scenario: 'A blue team authored a rule alerting strictly when `powershell.exe` runs with `-EncodedCommand`.',
        question: 'How does an adversary evade that brittle rule without changing tools?',
        options: [
          'Use shortened PowerShell flags like `-enc` or `-e`, or invoke `FromBase64String` via stdin.',
          'Reboot the domain controller twice.',
          'Disable Ethernet jumbo frames.',
        ],
        correctIndex: 0,
        explanation: 'PowerShell accepts unambiguous prefixes (`-e`, `-en`, `-enc`) and alternate invocation vectors; rules must normalize flags or inspect ScriptBlock Event 4104.',
        domain: 'Detection Engineering',
      },
      {
        id: 'sec420-q2',
        scenario: 'You want guarantees that quarterly cloud agent updates have not silently broken your critical SIEM alerts.',
        question: 'Which Threat-Informed Defense practice catches broken detections automatically?',
        options: [
          'Continuous purple-team Atomic replay assertions running on staging hosts paired with Sigma CI fixture suites.',
          'Archival tape backups of syslog files once per year.',
          'Blocking DNS port 53 completely on SIEM indexers.',
        ],
        correctIndex: 0,
        explanation: 'Automated Atomic replay + positive/negative fixture testing verifies end-to-end sensor->SIEM alerting pipelines.',
        domain: 'Purple Team Operations',
      },
    ],
  },
];

export const EMERGING_TWENTY_SKILL_PATHS: SkillPath[] = [
  {
    id: 'pqc-identity-architect',
    title: 'Post-Quantum Cryptography, ZK & FIDO2 Architect',
    role: 'Principal Applied Cryptographer / IAM Architect',
    description: 'Lead enterprise migration to FIPS 203 ML-KEM hybrid TLS, origin-bound WebAuthn FIDO2 passkeys, Active Directory Tier-0, and ZK/MPC verification.',
    estimatedHours: 68,
    courseIds: [
      'post-quantum-cryptography-hndl',
      'applied-cryptography-iam',
      'quantum-safe-tls-fido2-passkeys',
      'zero-knowledge-mpc-threshold',
      'active-directory-kerberos-defense',
    ],
    focusAreas: ['ML-KEM-768 PQC', 'WebAuthn FIDO2', 'ZK R1CS & MPC', 'Kerberos & Tier-0'],
  },
  {
    id: 'cloud-ebpf-supplychain-lead',
    title: 'Cloud-Native eBPF, Confidential Computing & SLSA 3 Engineer',
    role: 'Staff Cloud & DevSecOps Security Engineer',
    description: 'Eliminate container breakouts, enforce in-kernel Tetragon eBPF runtime policies, verify SEV-SNP confidential VMs, and lock CI/CD SLSA Level 3 provenance.',
    estimatedHours: 70,
    courseIds: [
      'cloud-kubernetes-hardening',
      'container-breakout-cgroups-forensics',
      'cicd-supply-chain-slsa3',
      'k8s-ebpf-tetragon-cilium-mesh',
      'confidential-computing-tee-enclaves',
      'terraform-iac-cloud-confused-deputy',
    ],
    focusAreas: ['Container Breakouts', 'eBPF Tetragon', 'SEV-SNP TEEs', 'SLSA 3 & IaC'],
  },
  {
    id: 'cyber-physical-5g-auto-space',
    title: '5G Core, Aerospace Satellite, Automotive CAN & OT/IoT Specialist',
    role: 'Embedded / RF / Cyber-Physical Security Researcher',
    description: 'Secure air-to-ground telecom, GNSS PNT satellite links, automotive SecOC CAN-FD ECUs, industrial Modbus PLCs, and WPA3/BLE wireless stacks.',
    estimatedHours: 74,
    courseIds: [
      'wireless-rf-air-security',
      'iot-embedded-devices-ot',
      '5g-core-openran-telecom-security',
      'satellite-gps-spoofing-aerospace',
      'automotive-can-v2x-ecu-security',
    ],
    focusAreas: ['5G SUCI/SBA', 'GNSS Anti-Spoof & SDLS', 'CAN SecOC & UDS', 'TPM 2.0 & OT DMZ'],
  },
  {
    id: 'offensive-systems-ai-redteam',
    title: 'Next-Gen Red Team, Agentic AI, Browser & Kernel Exploit Engineer',
    role: 'Principal Red Teamer & Vulnerability Researcher',
    description: 'Combine C++20/Rust memory safety, LibFuzzer bug hunting, V8 browser sandbox analysis, BYOVD kernel auditing, GraphQL/H2 smuggling, Smart Contracts, and MCP Agent red-teaming.',
    estimatedHours: 96,
    courseIds: [
      'rust-cpp-memory-systems-security',
      'browser-v8-jit-sandbox-escape',
      'fuzzing-libfuzzer-afl-sanitizers',
      'windows-kernel-byovd-ppl',
      'redteam-c2-amsi-etw-evasion',
      'graphql-grpc-http3-exploitation',
      'autonomous-agents-mcp-redteaming',
      'smart-contract-evm-defi-auditing',
      'macos-tcc-gatekeeper-esf-defense',
      'autonomous-purple-team-tid',
    ],
    focusAreas: ['Fuzzing & V8', 'BYOVD & C2/ETW-Ti', 'MCP Agents', 'H2 Smuggling & EVM'],
  },
];

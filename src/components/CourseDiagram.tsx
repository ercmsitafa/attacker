import React, { useState } from 'react';
import { Course } from '../types/curriculum';

interface CourseDiagramProps {
  course: Course;
}

export const CourseDiagram: React.FC<CourseDiagramProps> = ({ course }) => {
  const [imgError, setImgError] = useState(false);

  if (course.coverImage && !imgError) {
    return (
      <div className="aspect-[4/3] w-full overflow-hidden bg-zinc-100 border-b border-zinc-200">
        <img
          src={course.coverImage}
          alt={`${course.title} technical visual`}
          referrerPolicy="no-referrer"
          onError={() => setImgError(true)}
          className="w-full h-full object-cover transition-transform duration-300 group-hover:scale-[1.02]"
        />
      </div>
    );
  }

  return (
    <div className="aspect-[4/3] w-full overflow-hidden bg-[#F4F4F5] border-b border-zinc-200 flex items-center justify-center p-6">
      {course.id === 'soc-siem-incident-response' && (
        <svg viewBox="0 0 400 300" className="w-full h-full" aria-hidden="true">
          <defs>
            <pattern id="grid-soc" width="24" height="24" patternUnits="userSpaceOnUse">
              <path d="M 24 0 L 0 0 0 24" fill="none" stroke="#E4E4E7" strokeWidth="1" />
            </pattern>
          </defs>
          <rect width="400" height="300" fill="url(#grid-soc)" />
          <rect x="34" y="48" width="96" height="56" rx="4" fill="#09090B" />
          <text x="48" y="72" fill="#FFFFFF" fontSize="10" fontFamily="monospace">SYSMON ID:1</text>
          <text x="48" y="88" fill="#A1A1AA" fontSize="9" fontFamily="monospace">ProcessCreate</text>
          <rect x="34" y="124" width="96" height="56" rx="4" fill="#09090B" />
          <text x="48" y="148" fill="#FFFFFF" fontSize="10" fontFamily="monospace">SYSMON ID:10</text>
          <text x="48" y="164" fill="#A1A1AA" fontSize="9" fontFamily="monospace">lsass.exe Read</text>
          <rect x="34" y="200" width="96" height="56" rx="4" fill="#FFFFFF" stroke="#09090B" strokeWidth="1.5" />
          <text x="48" y="224" fill="#09090B" fontSize="10" fontFamily="monospace">AUTH 4624</text>
          <text x="48" y="240" fill="#52525B" fontSize="9" fontFamily="monospace">Kerberos TGS</text>

          <path d="M 130 76 L 195 150 M 130 152 L 195 152 M 130 228 L 195 154" stroke="#09090B" strokeWidth="1.5" />
          <rect x="195" y="106" width="170" height="92" rx="6" fill="#FFFFFF" stroke="#09090B" strokeWidth="2" />
          <rect x="195" y="106" width="170" height="24" rx="4" fill="#DC2626" />
          <text x="208" y="122" fill="#FFFFFF" fontSize="10" fontWeight="bold" fontFamily="monospace">SIGMA CORRELATION</text>
          <text x="208" y="148" fill="#09090B" fontSize="10" fontFamily="monospace">T1059.001 + T1003</text>
          <text x="208" y="166" fill="#52525B" fontSize="9" fontFamily="monospace">RAM: windows.malfind</text>
          <line x1="208" y1="180" x2="350" y2="180" stroke="#DC2626" strokeWidth="2" />
        </svg>
      )}

      {course.id === 'applied-cryptography-iam' && (
        <svg viewBox="0 0 400 300" className="w-full h-full" aria-hidden="true">
          <defs>
            <pattern id="grid-cry" width="24" height="24" patternUnits="userSpaceOnUse">
              <path d="M 24 0 L 0 0 0 24" fill="none" stroke="#E4E4E7" strokeWidth="1" />
            </pattern>
          </defs>
          <rect width="400" height="300" fill="url(#grid-cry)" />
          <rect x="38" y="54" width="136" height="84" rx="4" fill="#09090B" />
          <text x="52" y="78" fill="#DC2626" fontSize="10" fontWeight="bold" fontFamily="monospace">AEAD CIPHER</text>
          <text x="52" y="98" fill="#FFFFFF" fontSize="11" fontFamily="monospace">AES-256-GCM</text>
          <text x="52" y="118" fill="#A1A1AA" fontSize="9" fontFamily="monospace">96-bit Unique Nonce</text>

          <rect x="226" y="54" width="136" height="84" rx="4" fill="#FFFFFF" stroke="#09090B" strokeWidth="2" />
          <text x="240" y="78" fill="#09090B" fontSize="10" fontWeight="bold" fontFamily="monospace">GHASH TAG</text>
          <text x="240" y="98" fill="#52525B" fontSize="10" fontFamily="monospace">128-bit Integrity</text>
          <text x="240" y="118" fill="#DC2626" fontSize="9" fontFamily="monospace">timingSafeEqual()</text>

          <path d="M 174 96 L 226 96" stroke="#DC2626" strokeWidth="2" />

          <rect x="38" y="168" width="324" height="78" rx="4" fill="#FFFFFF" stroke="#09090B" strokeWidth="1.5" />
          <rect x="38" y="168" width="12" height="78" fill="#09090B" />
          <text x="64" y="194" fill="#09090B" fontSize="11" fontWeight="bold" fontFamily="monospace">OAUTH 2.1 + PKCE (S256) · SPIFFE mTLS</text>
          <text x="64" y="214" fill="#52525B" fontSize="10" fontFamily="monospace">code_challenge = BASE64URL(SHA256(verifier))</text>
          <text x="64" y="232" fill="#DC2626" fontSize="9" fontFamily="monospace">Argon2id (m=64MiB, t=3, p=1)</text>
        </svg>
      )}

      {course.id === 'wireless-rf-air-security' && (
        <svg viewBox="0 0 400 300" className="w-full h-full" aria-hidden="true">
          <defs>
            <pattern id="grid-wir" width="24" height="24" patternUnits="userSpaceOnUse">
              <path d="M 24 0 L 0 0 0 24" fill="none" stroke="#E4E4E7" strokeWidth="1" />
            </pattern>
          </defs>
          <rect width="400" height="300" fill="url(#grid-wir)" />
          {/* RF Concentric Arcs */}
          <circle cx="96" cy="146" r="24" fill="none" stroke="#DC2626" strokeWidth="2" />
          <circle cx="96" cy="146" r="46" fill="none" stroke="#09090B" strokeWidth="1.5" strokeDasharray="4 4" />
          <circle cx="96" cy="146" r="68" fill="none" stroke="#A1A1AA" strokeWidth="1" />
          <circle cx="96" cy="146" r="8" fill="#09090B" />

          <rect x="188" y="42" width="176" height="60" rx="4" fill="#09090B" />
          <text x="202" y="64" fill="#DC2626" fontSize="10" fontWeight="bold" fontFamily="monospace">802.11ax WPA3-SAE</text>
          <text x="202" y="84" fill="#FFFFFF" fontSize="9.5" fontFamily="monospace">802.11w PMF · EAP-TLS</text>

          <rect x="188" y="118" width="176" height="60" rx="4" fill="#FFFFFF" stroke="#09090B" strokeWidth="1.5" />
          <text x="202" y="140" fill="#09090B" fontSize="10" fontWeight="bold" fontFamily="monospace">BLE LESC P-256</text>
          <text x="202" y="160" fill="#52525B" fontSize="9.5" fontFamily="monospace">GATT Authen · Rotating RPA</text>

          <rect x="188" y="194" width="176" height="60" rx="4" fill="#FFFFFF" stroke="#09090B" strokeWidth="1.5" />
          <text x="202" y="216" fill="#09090B" fontSize="10" fontWeight="bold" fontFamily="monospace">SUB-GHZ 433/868 MHz</text>
          <text x="202" y="236" fill="#DC2626" fontSize="9.5" fontFamily="monospace">2-Way AES Nonce Challenge</text>
        </svg>
      )}

      {course.id === 'iot-embedded-devices-ot' && (
        <svg viewBox="0 0 400 300" className="w-full h-full" aria-hidden="true">
          <defs>
            <pattern id="grid-iot" width="24" height="24" patternUnits="userSpaceOnUse">
              <path d="M 24 0 L 0 0 0 24" fill="none" stroke="#E4E4E7" strokeWidth="1" />
            </pattern>
          </defs>
          <rect width="400" height="300" fill="url(#grid-iot)" />
          <rect x="34" y="44" width="150" height="114" rx="4" fill="#09090B" />
          <text x="48" y="68" fill="#DC2626" fontSize="10" fontWeight="bold" fontFamily="monospace">EDGE SoC / PCB</text>
          <text x="48" y="90" fill="#FFFFFF" fontSize="9.5" fontFamily="monospace">JTAG/SWD: eFuse Locked</text>
          <text x="48" y="110" fill="#A1A1AA" fontSize="9.5" fontFamily="monospace">UART: bootdelay=0</text>
          <text x="48" y="130" fill="#FFFFFF" fontSize="9.5" fontFamily="monospace">TPM 2.0 Measured Boot</text>

          <rect x="216" y="44" width="150" height="114" rx="4" fill="#FFFFFF" stroke="#09090B" strokeWidth="2" />
          <text x="230" y="68" fill="#09090B" fontSize="10" fontWeight="bold" fontFamily="monospace">FIRMWARE ROOTFS</text>
          <text x="230" y="90" fill="#52525B" fontSize="9.5" fontFamily="monospace">ReadOnly SquashFS</text>
          <text x="230" y="110" fill="#52525B" fontSize="9.5" fontFamily="monospace">ECDSA Signed OTA</text>
          <text x="230" y="130" fill="#DC2626" fontSize="9.5" fontFamily="monospace">OTP Anti-Rollback</text>

          <path d="M 184 100 L 216 100" stroke="#DC2626" strokeWidth="2" />

          <rect x="34" y="182" width="332" height="74" rx="4" fill="#FFFFFF" stroke="#09090B" strokeWidth="1.5" />
          <rect x="34" y="182" width="332" height="22" rx="2" fill="#DC2626" />
          <text x="48" y="197" fill="#FFFFFF" fontSize="10" fontWeight="bold" fontFamily="monospace">PURDUE LEVEL 3.5 OT DMZ &amp; MQTT mTLS</text>
          <text x="48" y="224" fill="#09090B" fontSize="9.5" fontFamily="monospace">TLS 1.3 CN ACL: devices/%c/# · Modbus TCP/502 Isolated</text>
          <text x="48" y="242" fill="#52525B" fontSize="9" fontFamily="monospace">Zero Direct IT -&gt; PLC Routing</text>
        </svg>
      )}

      {course.id === 'emerging-ai-zerotrust-edge' && (
        <svg viewBox="0 0 400 300" className="w-full h-full" aria-hidden="true">
          <defs>
            <pattern id="grid-ai" width="24" height="24" patternUnits="userSpaceOnUse">
              <path d="M 24 0 L 0 0 0 24" fill="none" stroke="#E4E4E7" strokeWidth="1" />
            </pattern>
          </defs>
          <rect width="400" height="300" fill="url(#grid-ai)" />
          <rect x="34" y="46" width="128" height="90" rx="4" fill="#FFFFFF" stroke="#09090B" strokeWidth="1.5" />
          <text x="46" y="68" fill="#DC2626" fontSize="9.5" fontWeight="bold" fontFamily="monospace">UNTRUSTED RAG</text>
          <text x="46" y="88" fill="#09090B" fontSize="9.5" fontFamily="monospace">External Docs</text>
          <text x="46" y="106" fill="#52525B" fontSize="9" fontFamily="monospace">Prompt Injection</text>
          <text x="46" y="122" fill="#52525B" fontSize="9" fontFamily="monospace">Sanitization Gate</text>

          <line x1="162" y1="90" x2="210" y2="90" stroke="#DC2626" strokeWidth="2.5" />

          <rect x="210" y="46" width="156" height="90" rx="4" fill="#09090B" />
          <text x="224" y="68" fill="#FFFFFF" fontSize="9.5" fontWeight="bold" fontFamily="monospace">TOOL RBAC POLICY</text>
          <text x="224" y="88" fill="#A1A1AA" fontSize="9.5" fontFamily="monospace">Read-Only Allowlist</text>
          <text x="224" y="106" fill="#DC2626" fontSize="9.5" fontFamily="monospace">Block wire_transfer()</text>
          <text x="224" y="122" fill="#FFFFFF" fontSize="9" fontFamily="monospace">Schema Validated</text>

          <rect x="34" y="164" width="332" height="90" rx="4" fill="#FFFFFF" stroke="#09090B" strokeWidth="2" />
          <text x="48" y="190" fill="#09090B" fontSize="10.5" fontWeight="bold" fontFamily="monospace">eBPF KERNEL L7 &amp; WEBAUTHN FIDO2</text>
          <text x="48" y="212" fill="#52525B" fontSize="9.5" fontFamily="monospace">CiliumNetworkPolicy: toFQDNs + HTTP GET /v1/docs/*</text>
          <text x="48" y="232" fill="#DC2626" fontSize="9.5" fontFamily="monospace">Origin-Bound Passkeys Defeat AiTM Reverse Proxies</text>
        </svg>
      )}

      {course.id === 'reverse-engineering-binary' && (
        <svg viewBox="0 0 400 300" className="w-full h-full" aria-hidden="true">
          <defs>
            <pattern id="grid-bin" width="24" height="24" patternUnits="userSpaceOnUse">
              <path d="M 24 0 L 0 0 0 24" fill="none" stroke="#E4E4E7" strokeWidth="1" />
            </pattern>
          </defs>
          <rect width="400" height="300" fill="url(#grid-bin)" />
          <rect x="36" y="42" width="166" height="216" rx="4" fill="#09090B" />
          <text x="50" y="66" fill="#DC2626" fontSize="10" fontWeight="bold" fontFamily="monospace">STACK FRAME [x86-64]</text>
          <line x1="50" y1="78" x2="188" y2="78" stroke="#27272A" />
          <rect x="50" y="90" width="138" height="34" fill="#18181B" stroke="#3F3F46" />
          <text x="58" y="111" fill="#E4E4E7" fontSize="9.5" fontFamily="monospace">buf[64]  [rsp+0x00]</text>
          <rect x="50" y="132" width="138" height="30" fill="#DC2626" />
          <text x="58" y="151" fill="#FFFFFF" fontSize="9.5" fontWeight="bold" fontFamily="monospace">STACK CANARY (gs:0x28)</text>
          <rect x="50" y="170" width="138" height="30" fill="#18181B" stroke="#3F3F46" />
          <text x="58" y="189" fill="#A1A1AA" fontSize="9.5" fontFamily="monospace">Saved RBP</text>
          <rect x="50" y="208" width="138" height="34" fill="#FFFFFF" />
          <text x="58" y="229" fill="#09090B" fontSize="9.5" fontWeight="bold" fontFamily="monospace">Saved RIP -&gt; ROP</text>

          <rect x="224" y="42" width="140" height="100" rx="4" fill="#FFFFFF" stroke="#09090B" strokeWidth="1.5" />
          <text x="236" y="66" fill="#09090B" fontSize="10" fontWeight="bold" fontFamily="monospace">XOR DECODER</text>
          <text x="236" y="88" fill="#52525B" fontSize="9.5" fontFamily="monospace">movzx eax, [rsi+rcx]</text>
          <text x="236" y="106" fill="#DC2626" fontSize="9.5" fontFamily="monospace">xor eax, 0x5a</text>
          <text x="236" y="124" fill="#52525B" fontSize="9.5" fontFamily="monospace">mov [rdi+rcx], al</text>

          <rect x="224" y="158" width="140" height="100" rx="4" fill="#FFFFFF" stroke="#09090B" strokeWidth="1.5" />
          <text x="236" y="182" fill="#09090B" fontSize="10" fontWeight="bold" fontFamily="monospace">MITIGATIONS</text>
          <text x="236" y="204" fill="#09090B" fontSize="9.5" fontFamily="monospace">Full RELRO · NX</text>
          <text x="236" y="222" fill="#09090B" fontSize="9.5" fontFamily="monospace">ASLR · PIE · CET</text>
          <text x="236" y="240" fill="#DC2626" fontSize="9.5" fontFamily="monospace">YARA uint16(0)==MZ</text>
        </svg>
      )}

      {course.id === 'rust-cpp-systems-security' && (
        <svg viewBox="0 0 400 300" className="w-full h-full" aria-hidden="true">
          <defs>
            <pattern id="grid-sys" width="24" height="24" patternUnits="userSpaceOnUse">
              <path d="M 24 0 L 0 0 0 24" fill="none" stroke="#E4E4E7" strokeWidth="1" />
            </pattern>
          </defs>
          <rect width="400" height="300" fill="url(#grid-sys)" />
          <rect x="34" y="46" width="152" height="104" rx="4" fill="#09090B" />
          <text x="48" y="70" fill="#DC2626" fontSize="10" fontWeight="bold" fontFamily="monospace">C++20 BOUNDS</text>
          <text x="48" y="92" fill="#FFFFFF" fontSize="9.5" fontFamily="monospace">std::span&lt;const u8&gt;</text>
          <text x="48" y="112" fill="#A1A1AA" fontSize="9.5" fontFamily="monospace">ASan + UBSan Clean</text>
          <text x="48" y="132" fill="#FFFFFF" fontSize="9" fontFamily="monospace">Zero Raw memcpy()</text>

          <rect x="214" y="46" width="152" height="104" rx="4" fill="#FFFFFF" stroke="#09090B" strokeWidth="2" />
          <text x="228" y="70" fill="#09090B" fontSize="10" fontWeight="bold" fontFamily="monospace">RUST BORROW</text>
          <text x="228" y="92" fill="#52525B" fontSize="9.5" fontFamily="monospace">#![forbid(unsafe)]</text>
          <text x="228" y="112" fill="#DC2626" fontSize="9.5" fontFamily="monospace">.get() + checked_add</text>
          <text x="228" y="132" fill="#09090B" fontSize="9" fontFamily="monospace">Zero UAF / Double-Free</text>

          <rect x="34" y="174" width="332" height="80" rx="4" fill="#FFFFFF" stroke="#09090B" strokeWidth="1.5" />
          <rect x="34" y="174" width="12" height="80" fill="#DC2626" />
          <text x="60" y="200" fill="#09090B" fontSize="10.5" fontWeight="bold" fontFamily="monospace">SYSTEMS SANDBOX ENGINE (g++ -std=c++20 -O2)</text>
          <text x="60" y="220" fill="#52525B" fontSize="9.5" fontFamily="monospace">Native ELF Compile + Borrow Checker Audit Gate</text>
          <text x="60" y="238" fill="#DC2626" fontSize="9" fontFamily="monospace">Spatial + Temporal + Concurrency Invariants</text>
        </svg>
      )}

      {course.id === 'ad-kerberos-identity' && (
        <svg viewBox="0 0 400 300" className="w-full h-full" aria-hidden="true">
          <defs>
            <pattern id="grid-ad" width="24" height="24" patternUnits="userSpaceOnUse">
              <path d="M 24 0 L 0 0 0 24" fill="none" stroke="#E4E4E7" strokeWidth="1" />
            </pattern>
          </defs>
          <rect width="400" height="300" fill="url(#grid-ad)" />
          <rect x="36" y="44" width="328" height="58" rx="4" fill="#09090B" />
          <text x="52" y="68" fill="#DC2626" fontSize="10" fontWeight="bold" fontFamily="monospace">TIER 0 · DOMAIN CONTROLLERS &amp; PAW</text>
          <text x="52" y="88" fill="#FFFFFF" fontSize="9.5" fontFamily="monospace">Protected Users · AES-256 KDC · Zero NTLM Cache</text>

          <rect x="36" y="120" width="154" height="134" rx="4" fill="#FFFFFF" stroke="#09090B" strokeWidth="1.5" />
          <text x="50" y="144" fill="#09090B" fontSize="10" fontWeight="bold" fontFamily="monospace">KRB5 TELEMETRY</text>
          <text x="50" y="166" fill="#52525B" fontSize="9.5" fontFamily="monospace">Event ID 4769</text>
          <text x="50" y="186" fill="#DC2626" fontSize="9.5" fontFamily="monospace">Block etype 0x17 RC4</text>
          <text x="50" y="206" fill="#52525B" fontSize="9.5" fontFamily="monospace">Enforce gMSA 240B</text>
          <text x="50" y="226" fill="#09090B" fontSize="9.5" fontFamily="monospace">Pre-Auth Required</text>

          <rect x="210" y="120" width="154" height="134" rx="4" fill="#FFFFFF" stroke="#09090B" strokeWidth="1.5" />
          <text x="224" y="144" fill="#09090B" fontSize="10" fontWeight="bold" fontFamily="monospace">ACL GRAPH AUDIT</text>
          <text x="224" y="166" fill="#DC2626" fontSize="9.5" fontFamily="monospace">Prune WriteDacl</text>
          <text x="224" y="186" fill="#52525B" fontSize="9.5" fontFamily="monospace">Block DCSync Rights</text>
          <text x="224" y="206" fill="#52525B" fontSize="9.5" fontFamily="monospace">Deny Unconstrained</text>
          <text x="224" y="226" fill="#09090B" fontSize="9.5" fontFamily="monospace">Tier-0 Isolation</text>
        </svg>
      )}

      {course.id === 'dfir-memory-ransomware' && (
        <svg viewBox="0 0 400 300" className="w-full h-full" aria-hidden="true">
          <defs>
            <pattern id="grid-dfir" width="24" height="24" patternUnits="userSpaceOnUse">
              <path d="M 24 0 L 0 0 0 24" fill="none" stroke="#E4E4E7" strokeWidth="1" />
            </pattern>
          </defs>
          <rect width="400" height="300" fill="url(#grid-dfir)" />
          <rect x="34" y="48" width="144" height="110" rx="4" fill="#09090B" />
          <text x="48" y="72" fill="#DC2626" fontSize="10" fontWeight="bold" fontFamily="monospace">VOLATILE DRAM</text>
          <text x="48" y="94" fill="#FFFFFF" fontSize="9.5" fontFamily="monospace">windows.malfind</text>
          <text x="48" y="114" fill="#DC2626" fontSize="9.5" fontFamily="monospace">PAGE_EXECUTE_RWX</text>
          <text x="48" y="134" fill="#A1A1AA" fontSize="9" fontFamily="monospace">Magic: 4D 5A (MZ)</text>

          <rect x="200" y="48" width="166" height="110" rx="4" fill="#FFFFFF" stroke="#09090B" strokeWidth="2" />
          <text x="214" y="72" fill="#09090B" fontSize="10" fontWeight="bold" fontFamily="monospace">$MFT TIMELINE</text>
          <text x="214" y="94" fill="#52525B" fontSize="9.5" fontFamily="monospace">$STANDARD_INFO vs</text>
          <text x="214" y="114" fill="#DC2626" fontSize="9.5" fontFamily="monospace">$FILE_NAME Anchor</text>
          <text x="214" y="134" fill="#09090B" fontSize="9" fontFamily="monospace">UsnJrnl + Prefetch</text>

          <rect x="34" y="180" width="332" height="74" rx="4" fill="#FFFFFF" stroke="#09090B" strokeWidth="1.5" />
          <rect x="34" y="180" width="332" height="22" rx="2" fill="#DC2626" />
          <text x="48" y="195" fill="#FFFFFF" fontSize="10" fontWeight="bold" fontFamily="monospace">CONTAINMENT PLAYBOOK (PRE-REBOOT)</text>
          <text x="48" y="222" fill="#09090B" fontSize="9.5" fontFamily="monospace">1. EDR Network Isolate · 2. Live RAM Dump · 3. Revoke Tokens</text>
          <text x="48" y="240" fill="#52525B" fontSize="9" fontFamily="monospace">Preserve Private Unbacked Implants Before Imaging</text>
        </svg>
      )}

      {![
        'soc-siem-incident-response',
        'applied-cryptography-iam',
        'wireless-rf-air-security',
        'iot-embedded-devices-ot',
        'emerging-ai-zerotrust-edge',
        'reverse-engineering-binary',
        'rust-cpp-systems-security',
        'ad-kerberos-identity',
        'dfir-memory-ransomware',
      ].includes(course.id) && (
        <svg viewBox="0 0 400 300" className="w-full h-full" aria-hidden="true">
          <defs>
            <pattern id={`grid-${course.code}`} width="24" height="24" patternUnits="userSpaceOnUse">
              <path d="M 24 0 L 0 0 0 24" fill="none" stroke="#E4E4E7" strokeWidth="1" />
            </pattern>
          </defs>
          <rect width="400" height="300" fill={`url(#grid-${course.code})`} />

          {/* Header Bar */}
          <rect x="30" y="34" width="340" height="44" rx="4" fill="#09090B" />
          <rect x="30" y="34" width="8" height="44" fill="#DC2626" />
          <text x="48" y="54" fill="#DC2626" fontSize="10" fontWeight="bold" fontFamily="monospace">
            {course.code} · {course.track.toUpperCase()}
          </text>
          <text x="48" y="69" fill="#FFFFFF" fontSize="9.5" fontFamily="monospace">
            {course.title.slice(0, 46)}
          </text>

          {/* Attack Vector Node */}
          <rect x="30" y="98" width="158" height="84" rx="4" fill="#FFFFFF" stroke="#09090B" strokeWidth="1.5" />
          <text x="42" y="118" fill="#DC2626" fontSize="9.5" fontWeight="bold" fontFamily="monospace">
            THREAT SURFACE
          </text>
          <text x="42" y="138" fill="#09090B" fontSize="9.5" fontFamily="monospace">
            {(course.tools[0] || 'Protocol Probe').slice(0, 22)}
          </text>
          <text x="42" y="156" fill="#52525B" fontSize="9" fontFamily="monospace">
            {(course.tools[1] || 'Boundary Audit').slice(0, 22)}
          </text>
          <text x="42" y="172" fill="#DC2626" fontSize="8.5" fontFamily="monospace">
            Lab: {course.labId}
          </text>

          {/* Control Connector */}
          <path d="M 188 140 L 212 140" stroke="#DC2626" strokeWidth="2.5" />

          {/* Defensive Telemetry Node */}
          <rect x="212" y="98" width="158" height="84" rx="4" fill="#09090B" />
          <text x="224" y="118" fill="#FFFFFF" fontSize="9.5" fontWeight="bold" fontFamily="monospace">
            ENFORCED CONTROL
          </text>
          <text x="224" y="138" fill="#A1A1AA" fontSize="9.5" fontFamily="monospace">
            {(course.tools[2] || 'Hardened Policy').slice(0, 22)}
          </text>
          <text x="224" y="156" fill="#FFFFFF" fontSize="9" fontFamily="monospace">
            {(course.tools[3] || 'Zero-Trust Gate').slice(0, 22)}
          </text>
          <text x="224" y="172" fill="#34D399" fontSize="8.5" fontFamily="monospace">
            VERIFIED ARCHITECTURE
          </text>

          {/* Bottom Spec Strip */}
          <rect x="30" y="202" width="340" height="60" rx="4" fill="#FFFFFF" stroke="#09090B" strokeWidth="1.5" />
          <rect x="30" y="202" width="340" height="18" rx="2" fill="#DC2626" />
          <text x="42" y="215" fill="#FFFFFF" fontSize="9" fontWeight="bold" fontFamily="monospace">
            {course.difficulty.toUpperCase()} LAB SPEC · {course.modules.length} MODULES · {course.durationHours} HRS
          </text>
          <text x="42" y="238" fill="#09090B" fontSize="9.5" fontFamily="monospace">
            {course.tools.slice(0, 4).join(' · ').slice(0, 52)}
          </text>
          <text x="42" y="253" fill="#52525B" fontSize="8.5" fontFamily="monospace">
            Certification Exam &amp; QR-Signed PDF Credential Ready
          </text>
        </svg>
      )}
    </div>
  );
};

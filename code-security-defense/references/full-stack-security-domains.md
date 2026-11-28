# Full-Stack 12-Layer Security Domains Matrix

This reference enforces **Requirement 2**: audit not only the surface code the user points to, but **every computing layer**—including systems, OS, kernel, networking, cloud, supply chain, cryptography, hardware/firmware/OT, AI/LLM, databases, client/mobile/WASM, and forensic logging.

---

## Domain 1: Web & API Security
- **Injection & Parsing:** SQLi, NoSQLi, LDAP/XPath/OS Command injection, SSTI (Server-Side Template Injection), GraphQL depth/batching/introspection abuse, SSRF (including cloud IMDS `169.254.169.254`, IPv6-mapped IPv4, DNS rebinding, redirect following).
- **Client & Browser Boundary:** Stored/Reflected/DOM XSS, **mXSS (Mutation XSS)**, CSRF/XSRF, Clickjacking, Open Redirect, Prototype Pollution, `postMessage` wildcard targetOrigin/missing origin check, CORS misconfiguration (`Access-Control-Allow-Origin: *` or reflected `Origin` + `Allow-Credentials: true`), missing CSP / `HttpOnly` / `Secure` / `SameSite` cookie flags.
- **API Authorization:** BOLA/IDOR (CWE-639), BFLA (Broken Function Level Authorization), Mass Assignment / BOPLA, unsafe file upload (MIME/magic-byte validation, zip/tar-slip, polyglot files, SVG script execution), rate-limit & resource-exhaustion absence.

## Domain 2: Application Logic, Serialization & Concurrency
- **Business Logic Flaws:** Race conditions / TOCTOU (CWE-367) in balance/coupon/quota/auth checks, floating-point currency rounding bugs (must use `Decimal(str(x))` / integer minor units), negative quantities/overflow, state-machine step skipping, replay attacks without idempotency keys/nonces.
- **Unsafe Deserialization & Code Eval:** Python `pickle`/`marshal`/`shelve`/`yaml.load` (without `SafeLoader`), Java `ObjectInputStream`/JNDI/SpEL/OGNL, PHP `unserialize`, .NET `BinaryFormatter`, JS `eval`/`new Function`/`vm.runInNewContext` (not a security sandbox!), unsafe regex catastrophic backtracking (ReDoS).
- **Error Handling & Resource Safety:** Information leakage in stack traces/verbose errors, swallowed security exceptions (`except: pass`, `finally: return`), temp-file races (`mktemp`), symlink traversal (`O_NOFOLLOW` missing), memory/FD exhaustion.

## Domain 3: Systems, OS Internals & Kernel Security
- **Memory Safety (C/C++/Unsafe Rust/Assembly/FFI):** Heap/stack buffer overflow (CWE-119/121/122/787), Use-After-Free (CWE-416), Double-Free (CWE-415), Out-of-Bounds Read (CWE-125), Integer Overflow/Underflow/Signedness (CWE-190/191), Format String (CWE-134), Uninitialized Memory, Type Confusion (CWE-843), Null-Pointer Deref.
- **OS Privilege & Boundary Controls:**
  - **Linux:** SUID/SGID binaries, overly broad POSIX capabilities (`CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, `CAP_NET_RAW`, `CAP_BPF`), writable `PATH`/`LD_LIBRARY_PATH`/`LD_PRELOAD`/`RPATH`/`RUNPATH`, unsafe `chroot` without pivot_root, permissive file modes (`0o777`/`0o666`), missing `seccomp-bpf`, AppArmor/SELinux disabled, `sysctl` hardening (`kernel.unprivileged_bpf_disabled=1`, `kernel.kptr_restrict=2`, `kernel.dmesg_restrict=1`, `kernel.yama.ptrace_scope>=1`, ASLR `randomize_va_space=2`).
  - **Windows:** DLL Search Order Hijacking (missing `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`), unquoted service paths, weak service/registry/named-pipe DACLs, token impersonation (`SeImpersonatePrivilege`/`SeDebugPrivilege`), driver/BYOVD exposure, missing DEP/ASLR/CFG/CET compiler flags (`/GS`, `/DYNAMICBASE`, `/NXCOMPAT`, `/GUARD:CF`).
  - **macOS:** Hardened Runtime disabled, dangerous entitlements (`com.apple.security.cs.allow-unsigned-executable-memory`, `disable-library-validation`), dylib hijacking, TCC bypass patterns, LaunchAgent/Daemon permissions.
- **Kernel & IPC:** Syscall validation (`copy_from_user` double-fetch races), `io_uring` / `eBPF` verifier & privilege restrictions, shared memory (`shm`/mmap) race conditions, insecure Unix domain socket / D-Bus / COM permissions, kernel module signing enforcement.

## Domain 4: Network & Protocol Security
- **Transport Security:** TLS < 1.2 (prefer TLS 1.3), disabled certificate/hostname verification (`verify=False`, `InsecureSkipVerify: true`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, custom trust-all `X509TrustManager`), plaintext protocols (`http://`, `ftp://`, `telnet://`, unencrypted Redis/MQTT/gRPC), missing HSTS, weak cipher suites (RC4, 3DES, NULL, EXPORT, CBC-with-padding-oracle).
- **Protocol Framing & Desync:** HTTP/1.1 vs HTTP/2/HTTP/3 Request Smuggling (`CL.TE`, `TE.CL`, `TE.TE`, H2.CL/H2.TE CRLF header injection), WebSocket CSWSH (Cross-Site WebSocket Hijacking — missing Origin validation), DNS rebinding / missing DNSSEC / cache poisoning, SMTP header injection, raw packet parser bounds checks.
- **Network Exposure & Egress Control:** Binding dev/internal services to `0.0.0.0` instead of `127.0.0.1`, missing egress firewall/allowlist (enabling silent exfiltration & reverse shells), covert channel exposure (DNS/ICMP tunneling).

## Domain 5: Cloud, Containers, Kubernetes & IaC
- **Containers (Docker/OCI):** Running as `root` (missing non-root `USER`), `privileged: true`, mounting host paths (`/`, `/etc`, `/proc`, `/sys`, `/var/run/docker.sock`), `hostPID`/`hostNetwork`/`hostIPC: true`, writable root filesystem (`readOnlyRootFilesystem: false`), `allowPrivilegeEscalation: true`, retaining dangerous capabilities instead of `drop: ["ALL"]`, unpinned base image tags (`:latest`), secrets baked into image layers/`ENV`/`ARG`.
- **Kubernetes:** Wildcard RBAC (`verbs: ["*"]`, `resources: ["*"]`), auto-mounted service account tokens (`automountServiceAccountToken: true` when unneeded), missing `NetworkPolicy` (default allow-all east-west & egress), unencrypted `etcd`, exposed kubelet/dashboard/metrics endpoints, missing Pod Security Standards (`restricted`) & admission control (OPA/Kyverno).
- **Cloud & IaC (Terraform/CloudFormation/Helm/Ansible):** Wildcard IAM (`Action: "*"`, `Resource: "*"`), public storage buckets/blobs/DB snapshots, IMDSv1 enabled instead of IMDSv2 hop-limit=1, hardcoded cloud keys instead of OIDC/workload identity federation, disabled CloudTrail/Audit logs, unencrypted KMS/volumes.

## Domain 6: Software Supply Chain, Build Systems & CI/CD
- **Dependency Hygiene:** Unpinned versions (`*`, `^`, `>=`, `latest`), missing lockfile integrity hashes, typosquatting / slopsquatting (AI-hallucinated package names), dependency confusion (private package names colliding with public registries), abandoned/compromised maintainers, missing SBOM (CycloneDX/SPDX).
- **Build & Lifecycle Execution Traps:** Malicious `preinstall`/`install`/`postinstall` scripts (`package.json`), arbitrary code in `setup.py`/`build.rs`/`Makefile`/`CMakeLists.txt`/`configure`/`m4` macros (XZ-Utils CVE-2024-3094 vector), `.git/hooks`, `conftest.py`, Python `.pth` auto-exec hooks, IDE workspace auto-tasks (`.vscode/tasks.json`, `.vscode/settings.json`).
- **CI/CD Pipelines (GitHub Actions / GitLab CI / Jenkins):** `pull_request_target` + untrusted PR checkout RCE, unquoted `${{ github.event.* }}` script injection, third-party Actions pinned by mutable tag (`@v3`) instead of full 40-char commit SHA, over-privileged `GITHUB_TOKEN` (`permissions: write-all`), leaking secrets in logs/artifacts, `curl ... | bash` without hash/Sigstore Cosign verification.

## Domain 7: Cryptography & Post-Quantum Readiness
- **Algorithm & Parameter Hygiene:** Ban MD5, SHA-1 (for integrity/signing), DES, 3DES, RC4, Blowfish, ECB mode, RSA < 2048-bit (BSI TR-02102 recommends >= 3000-bit or ECC >= 256-bit), PKCS#1 v1.5 encryption. Require AEAD (`AES-256-GCM`, `ChaCha20-Poly1305`) and modern password KDFs (`Argon2id`, `scrypt`, `bcrypt`, `PBKDF2-HMAC-SHA256` with high iterations + unique CSPRNG salt).
- **Implementation Flaws:** Nonce/IV reuse in GCM/CTR/ChaCha20 (catastrophic keystream/tag recovery), non-constant-time secret/MAC comparisons (must use `hmac.compare_digest` / `crypto.timingSafeEqual`), non-cryptographic RNG (`Math.random`, Python `random`, C `rand()`), hardcoded keys/salts/IVs, home-rolled crypto ("XOR/Base64 as encryption").
- **Post-Quantum Cryptography (PQC):** Plan hybrid migration toward **NIST FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)**, and **FIPS 205 (SLH-DSA)** for long-lived confidentiality ("Harvest Now, Decrypt Later") and long-term firmware/artifact signatures.

## Domain 8: Hardware, Firmware, Embedded, IoT & OT/ICS
- **Firmware & Boot Chain:** Missing Secure Boot / unsigned OTA firmware updates, rollback attacks (missing monotonic anti-rollback counter), hardcoded JTAG/SWD/UART root shells left enabled in production, plaintext secrets in flash/EEPROM, disabled flash readout protection.
- **Microarchitectural & Physical Side Channels:** Speculative execution barriers (`lfence`/retpoline/IBRS where processing secrets across trust boundaries), cache-timing leaks in crypto tables, DMA attacks (missing IOMMU/VT-d/SMMU protection), fault/glitch injection on critical auth branches.
- **OT/ICS & Automotive:** Unauthenticated Modbus/DNP3/OPC-UA/BACnet/MQTT/CAN-bus commands, flat IT/OT networks, missing IEC 62443 zone/conduit segmentation and ISO/SAE 21434 vehicle gateway authentication.

## Domain 9: AI, ML, LLM & Agentic/MCP Security
- **Prompt & Agentic Hijacking (OWASP LLM & Agentic Top 10 / MITRE ATLAS):** Direct & **Indirect Prompt Injection** (malicious instructions embedded in retrieved web pages, emails, PDFs, DB rows, tool outputs, or code comments), **Agent Goal Hijack**, **MCP / Tool-Description Poisoning**, **Excessive Agency** (agent given destructive shell/DB/payment tools without human-in-the-loop approval or least privilege).
- **Model & Pipeline Security:** Unsafe model loading (`pickle` / `torch.load(..., weights_only=False)` / Keras Lambda layers / malicious GGUF/ONNX parsers → RCE), RAG/training data poisoning, PII memorization & cross-tenant RAG leakage, unbounded token/tool recursion (denial-of-wallet), unvalidated LLM output passed directly into SQL/shell/HTML/code-exec (`eval`).

## Domain 10: Database, Identity, Authentication & Access Control
- **Identity & AuthN:** Weak password storage, missing MFA/WebAuthn/Passkeys, account enumeration via timing/error differences, session fixation, predictable reset tokens, OAuth2/OIDC flaws (`state`/`PKCE` missing, wildcard `redirect_uri`, token leakage in URL fragment/Referer), SAML XML signature wrapping, JWT flaws (`alg: none`, RS256→HS256 algorithm confusion, unvalidated `kid`/`jku`/`x5u`, missing `exp`/`iss`/`aud`, weak HMAC secret).
- **Authorization & Multi-Tenancy:** Missing server-side AuthZ checks (relying on UI/client checks), fail-open middleware, horizontal/vertical privilege escalation, missing Row-Level Security (RLS) or tenant-ID scoping in queries/caches/vector stores, overly privileged DB service accounts (app running as `sa`/`postgres`/`root`).

## Domain 11: Mobile, Desktop, Browser Extensions & WebAssembly
- **Mobile (OWASP MASVS — Android/iOS):** Exported Android Activities/Services/Receivers/ContentProviders without permissions, WebView `setJavaScriptEnabled` + `addJavascriptInterface` / `allowUniversalAccessFromFileURLs`, cleartext traffic allowed, insecure storage (`SharedPreferences`/SQLite without Keystore/Keychain), backup enabled (`android:allowBackup="true"`), missing certificate pinning where required, deep-link/intent hijacking.
- **Desktop / Electron / Extensions:** Electron `nodeIntegration: true`, `contextIsolation: false`, `sandbox: false`, `webSecurity: false`; browser extension over-privileged `host_permissions: ["<all_urls>"]`, `unsafe-eval` in MV3, content-script message spoofing; WASM linear-memory bounds bugs & unsafe host-function imports.

## Domain 12: Logging, Auditability & Forensic Integrity
- **Blind Spots & Tampering:** Missing audit trails for auth, privilege change, data export, and security-config edits; log injection (CRLF/ANSI escape spoofing); unencrypted/mutable logs; PII/passwords/tokens/JWTs/credit cards dumped into application logs, crash dumps, or APM traces (violates GDPR Art. 5/32, PCI DSS, ANSSI, PIPA).

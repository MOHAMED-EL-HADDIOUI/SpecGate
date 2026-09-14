# Security Policy

## Reporting Security Vulnerabilities

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, email: **security@specgate.dev**

Include:
- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if available)

We will acknowledge receipt within 48 hours and provide a detailed response within 7 days.

## Security Model

### Threat Model

SpecGate treats all repository code and AI-generated code as **untrusted**.

**Adversaries:**
1. Malicious AI-generated code attempting sandbox escape
2. Malicious specifications attempting secret exfiltration
3. Supply-chain attacks via poisoned dependencies
4. Insider attacks modifying evidence store

### Security Controls

#### 1. Sandboxed Execution
- Process-level isolation
- Network disabled by default
- CPU and memory limits enforced
- Hard timeout (10s default)
- Minimal filesystem access

#### 2. Environment Sanitization
- All `*SECRET*`, `*TOKEN*`, `*PASSWORD*`, `*KEY*` environment variables stripped
- Whitelist-only approach for essential OS variables
- No credential forwarding

#### 3. Tamper-Evident Audit Trail
- SHA-256 cryptographic hash chaining
- Evidence bundle integrity verification
- Immutable evidence records in SQLite

#### 4. Dependency Integrity
- Lockfile hash recorded in evidence
- Detects silent dependency modifications
- Build reproducibility

#### 5. Secret Redaction
- Never echo secrets in terminal output
- Never include secrets in evidence bundles
- Reference by key name only

### Known Limitations

- **Sandbox:** Current MVP uses process-based isolation. Container/VM backends planned.
- **Formal Verification:** SMT solver integration is experimental (v0.4).
- **Network Isolation:** Relies on OS-level controls, not cryptographic enforcement.

### Dependency Security

SpecGate uses:
- `cargo-audit` for known vulnerabilities
- Minimal transitive dependency tree
- Pinned versions in lockfile

### Responsible Disclosure

We follow a 90-day coordinated disclosure timeline:
1. **Day 0:** Vulnerability reported
2. **Day 7:** Initial response and triage
3. **Day 30:** Patch development
4. **Day 60:** Patch testing
5. **Day 90:** Public disclosure + patch release

### Security Updates

Critical security patches are released as:
- Patch version bump (e.g., 0.1.0 → 0.1.1)
- GitHub Security Advisory
- Notification to all users via release notes

## Best Practices

### For Users

1. **Run SpecGate in isolated CI environments**
2. **Never run verification on untrusted host machines**
3. **Rotate secrets after verification runs**
4. **Audit evidence database access controls**
5. **Use dedicated service accounts for CI**

### For Integrators

1. **Validate evidence bundle signatures**
2. **Verify hash chain integrity**
3. **Store evidence in append-only storage**
4. **Implement rate limiting on verification endpoints**
5. **Monitor for anomalous verification patterns**

## Compliance

SpecGate is designed to support:
- SOC 2 Type II controls
- ISO 27001 information security management
- NIST SP 800-53 security controls
- OWASP verification guidelines

## Incident Response

In the event of a confirmed security incident:
1. Immediate notification to affected users
2. Hotfix release within 24 hours
3. Post-mortem published within 7 days
4. Root cause analysis and remediation plan

## Contact

Security team: security@specgate.dev

# Security Policy

## Supported Versions

rvault has no tagged releases yet. The `main` branch of this repository is
the only supported ref; fixes land there first. Prebuilt app builds, when
published, are cut from `main` at a stated commit.

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities through public GitHub issues.**

Instead, please report them through **GitHub private vulnerability
reporting** on this repository:

**https://github.com/PDG-Global/rvault-core/security/advisories/new**

(If the "Report a vulnerability" button is unavailable, private
vulnerability reporting is not yet enabled on the repository — in that
case please open no issue and contact the maintainers through a private
channel instead.)

We will acknowledge receipt of your vulnerability report within 48 hours
and will send a more detailed response within 72 hours indicating the next
steps in handling your report.

### What to Include

When reporting a vulnerability, please include:

- **Description**: Clear description of the vulnerability
- **Impact**: What could an attacker achieve?
- **Reproduction**: Step-by-step instructions to reproduce
- **Environment**: Versions, platforms, configurations affected
- **Mitigation**: Any suggested fixes or workarounds
- **Your contact**: How to reach you for follow-up questions
- **Disclosure preference**: Your preferred timeline for public disclosure

## Security Response Process

1. **Acknowledgment** (within 48 hours)
   - We confirm receipt of your report
   - Assign a tracking identifier

2. **Assessment** (within 72 hours)
   - Validate the vulnerability
   - Determine severity and impact
   - Identify affected versions

3. **Remediation** (timeline varies)
   - Develop and test a fix
   - Prepare security advisory
   - Coordinate release timing

4. **Disclosure**
   - Release patched version
   - Publish security advisory
   - Credit the reporter (unless anonymity requested)

## Disclosure Policy

We follow responsible disclosure practices:

- We ask that you give us reasonable time to address the issue before
  public disclosure
- We aim to address critical vulnerabilities within 30 days
- We will credit you in the advisory unless you prefer anonymity
- We will not take legal action against researchers who follow this policy

## Threat Model and Known Limitations

rvault's honest, current threat model — what the sync design protects
against today, what it deliberately exposes, and what is not built yet —
lives in [THREAT.md](THREAT.md) and is updated alongside the code. Please
read it before relying on rvault, in particular the **Current gaps
(R-series)** section near the top: several hardening items are still
partial or open, and **rvault is not yet recommended as your only password
manager — keep another copy of your passwords**.

Highlights, not a substitute for the full document:

- The sync server stores only ciphertext and opaque metadata; it cannot
  decrypt anything it holds, by construction.
- A malicious server cannot forge records a client will apply, but it can
  withhold data; some hardening against server-side and revoked-device
  misbehaviour (device-set epochs, pairing hardening) is still in progress
  — see THREAT.md for exact status.
- A vault whose control metadata was changed outside rvault opens as
  **Tampered**: read and export only.

## Security Audit History

| Date | Auditor | Scope | Results |
|------|---------|-------|---------|
| TBD | TBD | TBD | TBD |

No independent security audit has been completed yet.

---

*This security policy is subject to change. Please refer to the latest
version in the repository.*

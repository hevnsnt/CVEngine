# Crypto readiness

The Crypto readiness check answers three questions about every TLS terminator and SSH server cvENGINE has audited, in this order of urgency:

1. Which services use cryptography that is **broken today** (TLS 1.0 or 1.1, SSLv3, weak ciphers, an RSA key under 2048 bits, a SHA-1 or MD5
   signed certificate, SHA-1 SSH key exchange)?
2. Which internet-facing services still use a **classical key exchange only**, so that traffic recorded today could be decrypted once a
   cryptographically relevant quantum computer exists ("harvest now, decrypt later")?
3. Which are already **post-quantum ready**, because the server selects a hybrid ML-KEM key exchange when a client offers one?

Nothing here is a new scan. The check reads what the TLS audit (task kind `testssl`) and the SSH inspection (task kind `ssh_probe`) already
collect, plus one ordinary TLS handshake the Sentinel adds to the TLS audit (below). The server code is `web/cveFeed/crypto_readiness.py`; the
REST, MCP and export code is `web/agentapi/crypto_api.py`; the page is `web/static/cve/crypto.js`.

## The facts behind it

| Source | What it says that matters here |
| --- | --- |
| CISA, NSA and the Office of the National Cyber Director, *Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities*, December 2, 2026 ([cisa.gov](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)) | Frontier AI models have disclosed discoveries that "impact the security of some cryptography currently in use"; the current assessment is that they "do not present an immediate and widespread threat to that cryptography", and that industry and government must "expeditiously upgrade". It points to Executive Order 14412. **It names no algorithm, no affected product, no deadline and no technical step.** It is a reason to move faster on the plan below, not a new rule, and the check does not treat it as one. |
| Executive Order 14412, *Securing the Nation Against Advanced Cryptographic Attacks*, June 22, 2026 (91 FR 38483, [govinfo.gov](https://www.govinfo.gov/content/pkg/FR-2026-06-25/html/2026-12909.htm)) | Federal high value assets and high impact systems use post-quantum cryptography for **key establishment by December 31, 2030** and for **digital signatures by December 31, 2031**. A proposed FAR rule requires covered contractors to comply with NIST's FIPS, including the post-quantum algorithms, by December 31, 2030. Within 270 days CISA and NIST publish the **minimum elements of a cryptographic bill of materials** (CBOM), and a proposed FAR rule makes contractor vulnerability disclosure programs take reports of cryptographic weaknesses, including non-FIPS algorithms. |
| OMB Memorandum M-26-15, *Execution of the Migration to Post-Quantum Cryptography*, June 24, 2026 ([whitehouse.gov](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf)) | Agencies support **TLS 1.3 or a successor by January 2, 2030** (consistent with EO 14306); TLS 1.3 is "foundational for deploying PQC at the network level". Hybrid architectures (a classical algorithm with ML-KEM or ML-DSA) are allowed on the agency's own risk assessment. Systems that cannot support PQC or hybrid cryptography are identified for replacement. Full migration by 2035, aligned with NIST IR 8547. |
| NIST IR 8547, *Transition to Post-Quantum Cryptography Standards*, final, October 2026 ([doi.org/10.6028/NIST.IR.8547](https://doi.org/10.6028/NIST.IR.8547)) | NIST **deprecates quantum-vulnerable public-key cryptography after 2030 and disallows it after 2035** (RSA, DH and ECDH key establishment; RSA, ECDSA and EdDSA signatures). The window does not move the earlier federal deadlines. ML-KEM is the only approved post-quantum key establishment scheme; ML-KEM-768 is the recommended default. It names "harvest now, decrypt later" as the reason key establishment is urgent. |
| FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), August 2024 ([csrc.nist.gov](https://csrc.nist.gov/pubs/fips/203/final)) | The standardized post-quantum key encapsulation and signature algorithms. |
| NSA, *Announcing the Commercial National Security Algorithm Suite 2.0* (CNSA 2.0, cybersecurity advisory, September 2022, on nsa.gov) | National security systems use ML-KEM-1024 and ML-DSA-87; web browsers, servers and cloud services support and prefer CNSA 2.0 by 2025 and use it exclusively by 2033. cvENGINE reports ML-KEM-768 hybrids as ready, because that is what the public web negotiates; CNSA 2.0 levels are a separate requirement for national security systems. |
| IETF: `X25519MLKEM768` (TLS supported group 0x11EC, draft-ietf-tls-ecdhe-mlkem), RFC 9794 (hybrid terminology) | The hybrid group current browsers offer first. `SecP256r1MLKEM768` (0x11EB) and `SecP384r1MLKEM1024` (0x11ED) are its NIST-curve siblings. The withdrawn draft `X25519Kyber768Draft00` is not FIPS 203 and is not counted. |
| OpenSSH ([openssh.com/pq.html](https://openssh.com/pq.html)) | Post-quantum key agreement by default since 9.0 (`sntrup761x25519-sha512`); `mlkem768x25519-sha256` is the default since 10.0. OpenSSH 10.1 warns when a session is not post-quantum. |
| Platforms (as of December 2026) | Cloudflare and Amazon CloudFront offer `X25519MLKEM768` to browsers ([CloudFront](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html)). Azure Front Door's default **Standard** key exchange policy includes `X25519MLKEM768` and `SecP256r1MLKEM768` ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/frontdoor/tls-key-exchange-policy)). AWS Application and Network Load Balancers need a post-quantum TLS security policy selected on the listener ([AWS](https://aws.amazon.com/about-aws/whats-new/2025/11/network-load-balancers-post-quantum-key-exchange-tls/)). OpenSSL 3.5, BoringSSL and Go 1.24 support the hybrid group. |

## What is measured

| Data | Where it comes from | Older Sentinels |
| --- | --- | --- |
| Protocols offered (SSLv2 to TLS 1.3), cipher categories, named attacks | testssl.sh `-p -s -S -U -f` (existing TLS audit) | same |
| Hybrid groups the server supports (`FS_KEMs`) and its classical curves (`FS_ECDHE_curves`) | testssl.sh `-f` (already emitted; now stored) | same |
| Certificate key type and size, signature algorithm (`cert_keySize`, `cert_signatureAlgorithm`, per certificate) | testssl.sh `-S` (now stored) | same |
| **The group the server selects for a browser-like client** | one `openssl s_client -brief` handshake from the Sentinel (OpenSSL 3.5) offering `X25519MLKEM768` and `X25519` key shares, then `secp256r1` and `secp384r1`, in a current browser's order. Nothing is sent after the handshake. Sentinel result contract 15, the optional `key_exchange` object of a `testssl` result | **not measured** |
| SSH key exchange and host key algorithm lists, host key types and sizes | sshamble KEXINIT (existing `ssh_probe`) | same |

The handshake matters because support is not the same as selection: a server can support `X25519MLKEM768` and still prefer `X25519`, and then
every browser gets a classical key exchange. A server that takes the hybrid group only when it is offered alone is still classical for real
clients.

Gaps, named: IKE and IPsec, RDP's TLS, VPN gateways other than their HTTPS port, and SMTP STARTTLS beyond the TLS audit's existing STARTTLS ports
are not read today. Certificates are read from the TLS audit only (not from the certificate hygiene check of port 443 alone).

## The rules and their urgency

| State | Rule | Urgency and where it shows |
| --- | --- | --- |
| **Broken today** | An open finding of an existing check on the endpoint (`tls_legacy_protocol`, `tls_weak_key`, `tls_weak_signature`, the TLS audit's SSLv2, SSLv3, NULL, anonymous, export, low, 3DES or IDEA, RC4, weak Diffie-Hellman, SWEET32, FREAK, Logjam, DROWN, POODLE and ROBOT findings), or the stored reading itself (TLS 1.0 or 1.1 or SSL offered, an RSA key under 2048 bits, an MD5 or SHA-1 signature, an SSH `diffie-hellman-group1-sha1`, `group14-sha1`, `group-exchange-sha1` or SHA-1 GSS key exchange, an `ssh-rsa` or `ssh-dss` host key algorithm) | Real risk today. **Each keeps the severity its own check gave it; this check changes none.** It is the only state that reaches the weekly email, as one quiet line. |
| **Classical only** | The Sentinel's handshake completed and the server selected a classical group (or used RSA key transport), on an internet-facing endpoint; or an SSH server offers no post-quantum key exchange | A long-horizon planning risk: one **low** hygiene finding (`pqc_kex_classical`) per TLS terminator or SSH server, titled *Key exchange is not post-quantum on NAME: traffic recorded today can be decrypted later*, with the plain fix and the 2030 and 2035 dates in its text. |
| **Hybrid supported, choice not measured** | testssl.sh found a hybrid group supported and no Sentinel has measured which one a browser gets | No finding. The next audit by a current Sentinel decides it. |
| **Post-quantum ready** | The server selected an ML-KEM hybrid group; or an SSH server offers `mlkem768x25519-sha256` or `sntrup761x25519-sha512` (OpenSSH clients list those first) | Shown as ready. A host behind a CDN that already negotiates the hybrid group is ready, never flagged. |
| **Not measured** | No reading: a Sentinel older than contract 15 (even when its testssl.sh says `No KEMs offered`), a handshake that did not complete, an endpoint audited before this existed | **Never read as classical.** No finding. |

Certificates and host keys (RSA, ECDSA, EdDSA) are quantum-vulnerable too, but no post-quantum certificate can be bought for the public web yet
and the signature dates are later (2031 for federal systems, 2035 disallowed). They are **one informational roll-up** on the page (counts by key
family), never a per-host alert.

### Grouping and ranking

* **One terminator, one fix.** Endpoints with the same project, service, address, port and reading are one row and one finding, whatever the
  number of names: a load balancer serving 40 names is one finding that lists the 40 names.
* **Never crowds the urgent lists.** `pqc_kex_classical` is a planning check (`cveFeed.counts.PLANNING_CHECKS`): it is excluded from
  `actionable_hygiene` and the Findings page's Actionable filter, so it never appears in Fix first, Situations, Needs you now, the Hygiene tile,
  a host's score, the PDF's issue list or the weekly email's counts. It is listed under `status=all` and on the Crypto readiness page, where it
  can be assigned, accepted or commented on like any finding.
* **Internal endpoints** (inside a declared internal network or on a private address) are shown on the page but never get the finding: harvest now,
  decrypt later needs traffic on the internet.
* A finding resolves itself when a later audit sees the hybrid group selected, or when the endpoint has not been read for 45 days.

## What it deliberately does not flag

* Classical key exchange on an internal host, and anything the Sentinel could not measure.
* RSA, ECDSA or EdDSA certificates and host keys, per host.
* Symmetric ciphers and hashes at their current strength (AES-128, SHA-256): Grover's algorithm does not make them urgent.
* TLS 1.2 by itself: it is not broken; it cannot carry the hybrid group, which the classical-only state already says.
* The CISA statement's "recent SI advances": it names nothing a scanner can test.

## Where it shows

* **Page**: Findings, then *Crypto readiness* (`/cve/<project>/crypto/`, also for all projects): the counts per state (services and host
  names), the rows (worst first, internet-facing first), the dates, the certificate and host key roll-up, and the exports.
* **Overview**: the Health group's *Post-quantum readiness* row (`pq_readiness` in `GET /cve/api/overview`, `crypto_readiness.overview`): the
  internet-facing TLS terminators only, one count per state that adds up to their number, the hosts of each state (broken today first, then
  classical only), why it matters and a link here. When nothing is measured it says so in one sentence, and asks to update the Sentinels only
  when the Sentinels that ran the TLS audit report a result contract older than 15. It changes no other figure on the page.
* **REST**: `GET /api/v1/projects/<slug>/crypto-readiness` (`state`, `service`, `q`, `page`, `page_size`) and
  `GET /api/v1/projects/<slug>/crypto-readiness/export?format=json|csv|cbom` (JSON by default).
* **MCP**: `get_crypto_readiness` (with `format` it returns the export as text).
* **CBOM**: `format=cbom` is a CycloneDX 1.6 cryptographic bill of materials (validated against the official schema in the tests): one
  `cryptographic-asset` component per algorithm and protocol observed (key exchange groups, SSH key exchange methods, certificate keys and
  signatures, TLS versions, with `nistQuantumSecurityLevel` 0 for a quantum-vulnerable one and 3 or 5 for ML-KEM), one service per endpoint, and
  a dependency from each service to what it uses. It is meant to feed the CBOM minimum elements CISA and NIST are due to publish by March 2027.
* **Weekly email**: one line, only when a service is broken today. The classical-only item never reaches it.

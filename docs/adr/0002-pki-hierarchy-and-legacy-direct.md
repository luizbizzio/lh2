# ADR 0002: Root → intermediate → leaf for new installs; legacy-direct for v1

- Status: accepted (2026-11-30)

## Context
The v1 root is `CA:TRUE, pathlen:0` (`local-https.sh:1128`, verified). A path
length of 0 on the trust anchor forbids any intermediate below it, and relying
parties enforce it. Replacing a trusted root silently is forbidden.

## Decision
**New installs (`standard` profile):**
- Root CA:
  - ECDSA P-256, 10 years, `pathlen:1`, critical KU `keyCertSign|cRLSign`, SKI;
  - unique CN `Local HTTPS Root CA (<hostname> <id>)`;
  - **no name constraints on the root** (a constrained root could never be widened without re-trusting).
- Intermediate CA:
  - ECDSA P-256, 1 year, `pathlen:0`, KU `keyCertSign|cRLSign`, EKU `serverAuth`;
  - **critical NameConstraints** listing the approved DNS names/suffixes and trusted IP prefixes (ADR 0010);
  - a second, opt-in **compatibility** intermediate with non-critical, narrowly scoped constraints exists only for services that cannot parse critical ones (ADR 0012);
  - reissued automatically at 60 days remaining while the root key is online.
- Leaf:
  - ECDSA P-256 by default; RSA 2048/3072 per target when required;
  - EKU `serverAuth`, `CA:false`, KU `digitalSignature` (+`keyEncipherment` for RSA);
  - typed DNS and IP SANs; CN = primary DNS SAN (never relied on for matching);
  - AKI/SKI; 128-bit random positive serial; `NotBefore` = now − 1 h.
- A child never outlives its issuer.
- Issuance policy enforces the same scope **independently** of the X.509 constraints.

**Migrated v1 installs (`legacy-v1` profile, "legacy-direct"):**
- The imported v1 root signs leaves directly. The root certificate, key and fingerprint are kept byte-for-byte.
- v1 leaf profile: CN = hostname, v1 SAN order, KU digitalSignature, EKU serverAuth. v2 additionally adds AKI/SKI, random serials and a 1-hour `NotBefore` backdate.
- The PFX chain stays leaf + root, as in v1.
- Moving to the new hierarchy is an explicit, documented opt-in (`--new-hierarchy`, then `--new-hierarchy activate`; ADR 0013). It creates a new root that users must trust first; both roots coexist on devices until the user removes the old one, and the old root key is deleted at activation.

## Consequences
- Migrated installs keep the root key online and have no name constraints. The threat model states this.
- **Name constraints on the intermediate do not limit a stolen root key** in either profile (threat model 3.3).
- The `Issuer` interface (`Sign(publicKey, template) → cert`) hides both modes, and leaf keys are always generated where they are used. That interface is the seam for future CSR-based multi-server enrollment (ADR 0009).

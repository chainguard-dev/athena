# CGP-55q9-8mxf-pg9c

Improper Handling of Highly Compressed Data in JWEObjectJSON

## Affected packages

- **Ecosystem:** Maven
- **Package:** `com.nimbusds:nimbus-jose-jwt`
- **Package URL:** `pkg:maven/com.nimbusds/nimbus-jose-jwt`
- **Introduced:** 9.32
- **Fixed:** 10.10
- **Weaknesses:** CWE-409

**Affected code:**

- `com.nimbusds.jose.JWEObjectJSON.decrypt(JWEDecrypter)` (`src/main/java/com/nimbusds/jose/JWEObjectJSON.java:550-571`)

## Severity

- **CVSS_V3:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H`

## Details

### Root Cause
`JWEObjectJSON.decrypt()` calls `decrypter.decrypt()` immediately after verifying the encrypted state, but it fails to inspect `header.getCompressionAlgorithm()` or enforce any ciphertext-length check. The input-length guard present in the compact-serialization sibling (`JWEObject.java`) was never ported to `JWEObjectJSON.java`.

### Attack Vectors and Impact
An attacker can submit a general or flattened JWE JSON-serialized input containing a highly compressed payload. Because there is no input-length check or compression algorithm inspection, the payload bypasses the input cap and reaches the unbounded decompression sink in `DeflateUtils`, leading to heap exhaustion and a remote Denial of Service (DoS).

### Remediation
Port the `resolveMaxCompressedCipherTextLength()` check from `JWEObject.decrypt()` into `JWEObjectJSON.decrypt()` before invoking the decrypter. Ensure that if the compression algorithm is set, the ciphertext length is validated against the maximum allowed compressed ciphertext length.

## Sources

- [Advisory JSON](../../advisories/CGP-55q9-8mxf-pg9c/CGP-55q9-8mxf-pg9c.json)
- [Patch: CGP-55q9-8mxf-pg9c-pkg:maven_com.nimbusds_nimbus-jose-jwt@9.48.patch](../../advisories/CGP-55q9-8mxf-pg9c/CGP-55q9-8mxf-pg9c-pkg:maven_com.nimbusds_nimbus-jose-jwt@9.48.patch)

---

Published 2026-12-16T16:00:00Z · Modified 2026-12-16T16:00:00Z · Generated from the advisory JSON by `scripts/generate_advisory_list.py` — do not edit by hand.

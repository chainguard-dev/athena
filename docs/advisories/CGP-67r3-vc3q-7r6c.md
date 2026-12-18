# CGP-67r3-vc3q-7r6c

RCE via unsafe class loading and static initialization in ReflectDatumReader.readBytes

## Affected packages

- **Ecosystem:** Maven
- **Package:** `org.apache.avro:avro`
- **Package URL:** `pkg:maven/org.apache.avro/avro`
- **Introduced:** 1.7.0
- **Fixed:** 1.12.2
- **Weaknesses:** CWE-470

**Affected code:**

- `org.apache.avro.reflect.ReflectDatumReader.readBytes(Object, Schema, Decoder)` (`lang/java/avro/src/main/java/org/apache/avro/reflect/ReflectDatumReader.java:248`)

## Severity

- **CVSS_V3:** `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H`

## Details

### Root Cause
`readBytes()` calls `ReflectData.getClassProp()` on reader-schema `java-class` for BYTES fields, which loads the class with initialization enabled, executing its static initializer. The class is only used for an `isArray()` check, but the static initializer is still executed.

### Attack Vectors and Impact
An attacker can craft a schema with a `java-class` property on a BYTES field pointing to a class with a dangerous static initializer. When parsed, the class is loaded and initialized, executing the static initializer.

### Remediation
In `ReflectData.getClassProp()`, load the class with `Class.forName(name, false, cl)` (no initialization), so that resolving a `java-class` property does not run the class’s static initializer.

## Sources

- [Advisory JSON](../../advisories/CGP-67r3-vc3q-7r6c/CGP-67r3-vc3q-7r6c.json)
- [Patch: CGP-67r3-vc3q-7r6c-pkg:maven_org.apache.avro_avro@1.11.5.patch](../../advisories/CGP-67r3-vc3q-7r6c/CGP-67r3-vc3q-7r6c-pkg:maven_org.apache.avro_avro@1.11.5.patch)

---

Published 2026-12-16T16:00:00Z · Modified 2026-12-16T16:00:00Z · Generated from the advisory JSON by `scripts/generate_advisory_list.py` — do not edit by hand.

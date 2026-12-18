# CGP-vq2h-256x-3w27

XXE via JAXPXPathEngine due to raw InputSource bypassing DBF hardening

## Affected packages

- **Ecosystem:** Maven
- **Package:** `org.xmlunit:xmlunit-core`
- **Package URL:** `pkg:maven/org.xmlunit/xmlunit-core`
- **Introduced:** 0
- **Fixed:** 2.13.0
- **Weaknesses:** CWE-611

**Affected code:**

- `org.xmlunit.xpath.JAXPXPathEngine.selectNodes(String, Source)` (`xmlunit-core/src/main/java/org/xmlunit/xpath/JAXPXPathEngine.java:52-54,60-69,75-81`)

## Severity

- **CVSS_V3:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`

## Details

### Root Cause
`JAXPXPathEngine` converts the input `Source` to a raw `InputSource` and passes it directly to `XPath.evaluate()`. The JDK's internal XPath implementation then instantiates its own unconfigured `DocumentBuilder` to parse the document, completely bypassing the library's `DocumentBuilderFactory` hardening.

### Attack Vectors
- **Local File Disclosure**: Attacker passes a crafted XML document with external entities to the XPath engine, which parses it and resolves the entities.

### Remediation
Parse the `Source` into a DOM `Node` using a hardened `DocumentBuilder` (via `Convert.toDocument`) before passing it to `XPath.evaluate()`.

## Sources

- [Advisory JSON](../../advisories/CGP-vq2h-256x-3w27/CGP-vq2h-256x-3w27.json)
- [Patch: CGP-vq2h-256x-3w27-pkg:maven_org.xmlunit_xmlunit-core@2.11.0.patch](../../advisories/CGP-vq2h-256x-3w27/CGP-vq2h-256x-3w27-pkg:maven_org.xmlunit_xmlunit-core@2.11.0.patch)

---

Published 2026-12-16T16:00:00Z · Modified 2026-12-16T16:00:00Z · Generated from the advisory JSON by `scripts/generate_advisory_list.py` — do not edit by hand.

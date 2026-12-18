# CGP-p9w8-78mr-494m

StatefulRetryOperationsInterceptor derives cache keys from attacker-controlled args, enabling application-wide DoS by exhausting MapRetryContextCache

## Affected packages

- **Ecosystem:** Maven
- **Package:** `org.springframework.retry:spring-retry`
- **Package URL:** `pkg:maven/org.springframework.retry/spring-retry`
- **Introduced:** 0
- **Fixed:** 2.0.13
- **Weaknesses:** CWE-400

**Affected code:**

- `org.springframework.retry.interceptor.StatefulRetryOperationsInterceptor.invoke(MethodInvocation)` (`org/springframework/retry/interceptor/StatefulRetryOperationsInterceptor.java:148-190`)
- `org.springframework.retry.policy.MapRetryContextCache.put(Object,RetryContext)` (`org/springframework/retry/policy/MapRetryContextCache.java:75-82`)

## Severity

- **CVSS_V3:** `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H`

## Details

### Root Cause
When no `MethodArgumentsKeyGenerator` is configured, `StatefulRetryOperationsInterceptor.invoke()` builds the retry-state key directly from method arguments: for a single-argument method `defaultKey = args[0]` (line 157), otherwise `Arrays.asList(args)` (line 155). `createKey()` wraps it as `Arrays.asList(name, generatedKey)` (line 190). `RetryTemplate` stores this key in the shared `MapRetryContextCache` after the first failure, and the entry is NOT removed until the same key is re-presented and either succeeds or exhausts retries. `AnnotationAwareRetryOperationsInterceptor` uses ONE `MapRetryContextCache` instance for all `@Retryable(stateful=true)` and `@CircuitBreaker` methods (field at line 96). `MapRetryContextCache.put()` (line 78) checks `map.size() >= capacity` before put WITHOUT checking whether the key already exists, so even re-puts of existing circuit-breaker contexts are rejected at capacity. The default capacity is 4096 entries.

### Affected Locations
- `org.springframework.retry.interceptor.StatefulRetryOperationsInterceptor.invoke(MethodInvocation)` (lines 148–190): derives cache keys from attacker-controlled method arguments.
- `org.springframework.retry.policy.MapRetryContextCache.put(Object, RetryContext)` (lines 75–82): enforces capacity without checking for existing keys, causing `RetryCacheCapacityExceededException` → `TerminatedRetryException` once full.
- `org.springframework.retry.policy.SoftReferenceMapRetryContextCache.put(Object, RetryContext)` (lines 85–91): same capacity-check pattern, same vulnerability.

### Attack Vectors
- **Cache exhaustion via unique argument flooding**: A web endpoint delegates to `@Retryable(stateful=true) process(String orderId)` and throws on invalid orderId. Attacker sends 4096 HTTP requests each with a unique random orderId; each fails once, each leaves a cache entry keyed by that orderId. The next legitimate request to ANY stateful-retry or `@CircuitBreaker` method that encounters an error fails with `TerminatedRetryException("Could not register throwable")`. Persists until restart.
- **Cross-method impact**: Because `AnnotationAwareRetryOperationsInterceptor` uses a single shared `MapRetryContextCache` for all `@Retryable(stateful=true)` and `@CircuitBreaker` methods, exhausting the cache via one vulnerable endpoint denies stateful-retry service to all other methods in the application.

### Impact
An attacker who can call a `@Retryable(stateful=true)` method with arguments of their choosing can fill the shared `MapRetryContextCache` (default capacity 4096) with distinct keys. Once full, every subsequent stateful-retry invocation across the whole application — including unrelated `@CircuitBreaker` methods — fails immediately with `TerminatedRetryException`, denying service to legitimate users until restart.

### Trace
`HTTP param` → `MethodInvocation.getArguments()` → `StatefulRetryOperationsInterceptor.java:155-157 defaultKey=args[0]` → `:190 Arrays.asList(name, generatedKey)` → `DefaultRetryState(key)` → `RetryTemplate.java:482 retryContextCache.put(key, context)` → `MapRetryContextCache.java:78 map.size()>=capacity` → `RetryCacheCapacityExceededException` → `TerminatedRetryException`

## Sources

- [Advisory JSON](../../advisories/CGP-p9w8-78mr-494m/CGP-p9w8-78mr-494m.json)
- [Patch: CGP-p9w8-78mr-494m-pkg:maven_org.springframework.retry_spring-retry@1.3.4.patch](../../advisories/CGP-p9w8-78mr-494m/CGP-p9w8-78mr-494m-pkg:maven_org.springframework.retry_spring-retry@1.3.4.patch)

---

Published 2026-12-16T16:00:00Z · Modified 2026-12-16T16:00:00Z · Generated from the advisory JSON by `scripts/generate_advisory_list.py` — do not edit by hand.

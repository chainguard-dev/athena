# CGP-32vp-xqw5-673v

Keyset Pagination Widens Pre-Existing $or Filters, Bypassing Authorization Scoping in MongoDB Scroll Queries

## Affected packages

- **Ecosystem:** Maven
- **Package:** `org.springframework.data:spring-data-mongodb`
- **Package URL:** `pkg:maven/org.springframework.data/spring-data-mongodb`
- **Introduced:** 4.1.0-RC1, 5.1.0-M1, 5.2.0-M1
- **Fixed:** 5.0.8, 5.1.2, 5.2.0-RC1
- **Weaknesses:** CWE-943

**Affected code:**

- `org.springframework.data.mongodb.core.ScrollUtils$KeysetScrollDirector.createQuery(KeysetScrollPosition,Document,Document)` (`org/springframework/data/mongodb/core/ScrollUtils.java:163-169`)

## Severity

- **CVSS_V3:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`

## Details

### Root Cause
Spring Data MongoDB's keyset/`Window`-based scroll pagination is implemented in `ScrollUtils.KeysetScrollDirector`. The entry point `ScrollUtils.createKeysetPaginationQuery(Query query, String idPropertyName)` obtains a direction-specific `KeysetScrollDirector` (forward or reverse) and delegates to `director.createQuery(KeysetScrollPosition keyset, Document queryObject, Document sortObject)` to build the actual MongoDB filter for a non-initial scroll request (i.e. once `keyset.getKeys()` is non-empty).

`createQuery` calls a private helper, `getKeysetCriteria(Document queryObject, Document sortObject, List<String> sortKeys, Map<String, Object> keysetValues)`, to compute the pagination predicate. That helper initializes its result list by copying the query's EXISTING top-level `$or` array out of `queryObject` (`queryObject.getOrDefault("$or", Collections.emptyList())`), then appends newly generated range alternatives reflecting the keyset cursor (e.g. `{_id: {$gt: 10}}` for ascending `_id` forward scrolling) onto that same list. `createQuery` then takes this combined list and overwrites the query's `$or` key with it (`filterQuery.put("$or", or)`), discarding the distinction between "predicates that must hold for every result" and "the new continuation condition".

MongoDB evaluates a `$or` array as a logical disjunction across ALL of its members. Consequently, once the original `$or` branches and the keyset continuation condition are flattened into one array, the generated query means "original branch 1, OR original branch 2, OR ..., OR continuation-condition" rather than the intended "(original filter) AND (continuation condition)". Any top-level restriction expressed via `$or` is silently widened to also admit any document whose sort key alone satisfies the pagination continuation condition, independent of whether it satisfies any of the original restriction's alternatives.

### Affected Locations
- `org.springframework.data.mongodb.core.ScrollUtils$KeysetScrollDirector.createQuery(KeysetScrollPosition,Document,Document)`: merges the helper's combined predicate list back into the top-level `$or` key of the executed filter, erasing the AND relationship between the original query and the continuation condition.
- `org.springframework.data.mongodb.core.ScrollUtils$KeysetScrollDirector.getKeysetCriteria(Document,Document,List,Map)`: seeds the returned predicate list with the original query's existing `$or` array before appending the keyset range alternatives, which is the point where the original restriction's semantics are conflated with the new continuation predicate.
- `ScrollUtils.ReverseKeysetScrollDirector` (backward scrolling) extends `KeysetScrollDirector` and overrides only `getSortObject` and `postPostProcessResults`; it does NOT override `createQuery` or `getKeysetCriteria`, so backward (`Direction.BACKWARD`) keyset scrolling builds its filter through the identical vulnerable merge logic and is equally affected.
- Both `org.springframework.data.mongodb.core.MongoTemplate.doScroll(Query, ...)` and `org.springframework.data.mongodb.core.ReactiveMongoTemplate.doScroll(Query, ...)` invoke `ScrollUtils.createKeysetPaginationQuery(query, idPropertyName)` and execute the resulting (incorrectly widened) filter document directly against MongoDB; these are the production call paths through which application code reaches the flawed logic, for both imperative and reactive templates, and for any repository method ending in `.scroll(ScrollPosition)`.

### Attack Vectors
- **Cross-tenant / authorization scope bypass via keyset scroll disjunction.** When application code passes a `Query` whose `queryObject` already contains a top-level `$or` used to restrict visibility (e.g. to one or more tenant IDs) and then performs a non-initial forward keyset scroll, the generated MongoDB filter ORs the keyset continuation condition in alongside the original `$or` branches instead of ANDing it against the whole filter. Example:
 ```json
 {
 "inputQueryObject": {
 "$or": [
 { "tenantId": "tenant-A" },
 { "tenantId": "tenant-B" }
 ]
 },
 "sortObject": { "_id": 1 },
 "keysetValues": { "_id": 10 },
 "candidateDocument": { "_id": 11, "tenantId": "tenant-C" },
 "vulnerableGeneratedQuery": {
 "$or": [
 { "tenantId": "tenant-A" },
 { "tenantId": "tenant-B" },
 { "_id": { "$gt": 10 } }
 ]
 }
 }
 ```
 Here a document belonging to `tenant-C` (outside the authorized `tenant-A`/`tenant-B` scope) is returned purely because its `_id` (11) satisfies the unrelated keyset continuation condition `_id > 10`, demonstrating disclosure of a record the original authorization filter was meant to exclude.
- **Backward (reverse) keyset scroll disjunction.** Because `ReverseKeysetScrollDirector` inherits `createQuery`/`getKeysetCriteria` unchanged from the forward director, the identical widening occurs for `Direction.BACKWARD` scroll requests, so the bypass is reachable in both scroll directions, not only forward/ascending traversal.
- **Generalized authorization-predicate widening.** The flaw lies in generic `Document`/`$or` merging logic independent of what the `$or` branches represent, so any access-control pattern an application layers on top of keyset pagination via a top-level `$or` -- owner/ACL allow-lists, soft-delete visibility flags, multi-condition authorization checks, or any other row-level restriction expressed as `$or` -- is subject to the same bypass whenever that query is scrolled with a non-initial `KeysetScrollPosition`.

### Impact
An authenticated caller who can trigger a keyset/`Window`-based scroll query (via `MongoTemplate.doScroll`, `ReactiveMongoTemplate.doScroll`, or any repository method using `.scroll(ScrollPosition)`) against a collection whose access control is implemented using a top-level `$or` in the query can receive documents outside their authorized scope once the scroll position is non-initial (i.e., any page after the first). This constitutes unauthorized disclosure of data belonging to other tenants, other owners, or otherwise-restricted records, purely as a side effect of pagination, with no need to otherwise defeat the application's authorization logic. The scope of exposure grows with the number of documents matching the continuation condition, independent of the original restriction.

### Trace
1. Application code invokes a scroll-capable query (e.g., a repository method ending in `.scroll(ScrollPosition)`, or direct use of `MongoTemplate.doScroll` / `ReactiveMongoTemplate.doScroll`) with a `Query` whose `queryObject` already contains a top-level `$or` (commonly encoding tenant/authorization scoping) and a non-initial `KeysetScrollPosition` (i.e. `keyset.getKeys()` non-empty).
2. `MongoTemplate.doScroll` / `ReactiveMongoTemplate.doScroll` calls `ScrollUtils.createKeysetPaginationQuery(query, idPropertyName)`.
3. `createKeysetPaginationQuery` selects the forward or reverse `KeysetScrollDirector` and calls `director.createQuery(keyset, query.getQueryObject(), sortObject)`.
4. `createQuery` calls `getKeysetCriteria(queryObject, sortObject, sortKeys, keysetValues)`, which seeds its result list with the original query's existing `$or` array and appends the generated keyset range alternatives to that same list.
5. `createQuery` overwrites the filter's `$or` key with this combined list, producing a single MongoDB filter where the original restriction's alternatives and the new continuation condition sit side by side inside one `$or`.
6. The resulting `Document` filter is executed directly against MongoDB by the template, and any document matching ANY alternative -- including the unrelated keyset continuation condition -- is returned to the caller, bypassing the original `$or`-based restriction.

## Sources

- [Advisory JSON](../../advisories/CGP-32vp-xqw5-673v/CGP-32vp-xqw5-673v.json)
- [Patch: CGP-32vp-xqw5-673v-pkg:maven_org.springframework.data_spring-data-mongodb@4.5.13.patch](../../advisories/CGP-32vp-xqw5-673v/CGP-32vp-xqw5-673v-pkg:maven_org.springframework.data_spring-data-mongodb@4.5.13.patch)

---

Published 2026-12-16T16:00:00Z · Modified 2026-12-16T16:00:00Z · Generated from the advisory JSON by `scripts/generate_advisory_list.py` — do not edit by hand.

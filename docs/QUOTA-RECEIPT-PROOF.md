# Outstanding tenant quota receipts

The earlier transaction harness releases one receipt immediately. The new
`prove_outstanding_receipts_release_independently` harness holds two committed
receipts on the same `TenantQuota`, sets all four limits to zero, and releases
the older receipt first. Each transaction charges a symbolic resource and
`u64` amount against arbitrary starting usage. Only successful charges are
assumed. The expected remaining usage is derived from the younger request,
not from either receipt's contents. After the second release every counter
must equal its baseline and every limit must still be zero.

Reproduce locally with `scripts/kani-harness.sh kernel prove_outstanding_receipts_release_independently`.
Kani 0.68.0: 0 of 315 checks failed (3 unreachable). This covers same-resource
and distinct-resource charges. It does not establish receipt provenance across
tenants or resets, arbitrary receipt histories, concurrency, or hardware behavior.

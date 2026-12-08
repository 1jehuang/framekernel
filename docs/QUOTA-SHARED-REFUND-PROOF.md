# Shared and reconstructed object refunds

`quota::kani_proofs::prove_shared_and_thawed_object_refunds` checks the production `ObjLedger`, `KObj::drop`, and `alloc::sync::Arc`. Two references share the original token. An independently reconstructed object obtains its own forced charge after the limit is lowered to zero. Dropping a non-final reference refunds nothing. In either final-drop order, the first object refunds exactly its charge and the second restores the initial usage, without changing the lowered limit.

Run locally with `scripts/kani-harness.sh kernel prove_shared_and_thawed_object_refunds`. Kani 0.68.0 reported 0 of 745 checks failed (13 unreachable). Baseline usage and charge size are symbolic `u64`s subject to representability of both live charges. This is a sequential lifetime proof, not a proof that every snapshot decoder establishes that precondition, or that every syscall constructs the right object graph.

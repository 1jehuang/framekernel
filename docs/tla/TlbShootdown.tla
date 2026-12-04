---------------------------- MODULE TlbShootdown ----------------------------
(***************************************************************************)
(* TLB shootdown with per-CPU root sets, PCID NOFLUSH CR3 switches, KPTI    *)
(* shadow roots and the CoW fork downgrade / CoW break / root teardown      *)
(* flushes, derived from crates/hal/src/tlb.rs + crates/hal/src/paging.rs  *)
(* at 8924376 (ROOT_SCOPE=false since 5ae0d19). See docs/tla/README.md for *)
(* the action -> function mapping table and the abstractions.              *)
(*                                                                         *)
(* One user VA per root. A root's user-half translation is cached in the   *)
(* TLB under the root's kernel PCID (k) or its KPTI partner (k|0x800, the  *)
(* shadow root, which shares the user-half tables). PCIDs are 1:1 with     *)
(* live roots (pcid::TABLE), so a TLB entry is tagged by its root; a full  *)
(* responder flush (InvpcidAll / CR4.PGE toggle) drops every PCID, an      *)
(* initiator's plan_local_dual drops the VA in both PCIDs of the pair.     *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    CPUS,        \* tlb::ONLINE CPUs
    ROOTS,       \* user PML4 physical addresses (reusable after teardown)
    K,           \* tlb::KERNEL_ROOT (never noted in a root set)
    FRAMES,      \* physical user frames
    SLOTS,       \* tlb::ROOT_SLOTS
    ROOT_SCOPE,  \* tlb::ROOT_SCOPE (FALSE at 5ae0d19)
    BYPASS,      \* model a CR3 write that skips note_cr3 (hypothetical)
    TIMEOUT,     \* shootdown may give up (SPINS exhausted / pinned CPU)
    MaxOps       \* bound on fork/break/teardown operations

None == "none"
Entry == [root : ROOTS, frame : FRAMES, w : BOOLEAN]
NoPte == [f |-> 0, w |-> FALSE]

VARIABLES
    cr3,      \* root whose tables the MMU walks (shadow folded into its root)
    mode,     \* "user" | "kern" | "idle" (IF=1 only in user and idle)
    pc,       \* "free" | "sw_slot" | "sw_load" | "sw_pub" | "op_lock" | "op_wait"
    tgt,      \* root being switched to (switch_pml4)
    pair,     \* published KPTI CR3 pair (set_cr3_pair); K = none
    tlb,      \* cached translations per CPU
    rs,       \* tlb::ROOTS[c] (as a set, |rs| <= SLOTS)
    ovf,      \* tlb::ROOTS_OVF[c]
    last,     \* tlb::LAST_NOTED[c]
    userCpu,  \* tlb::USER_CPU[c]
    alive,    \* root registered and schedulable
    leaked,   \* root leaked after an unacknowledged teardown flush
    pte,      \* leaf of the VA in each root: [f, w]
    cow,      \* leaf carries FLAG_COW
    ref,      \* cowref / frame reference count
    lock,     \* tlb::LOCK holder
    op,       \* per-CPU shootdown operation in progress
    pend,     \* CPUs with an unanswered TLB IPI (ACK < REQ_GEN)
    acked,    \* CPUs that answered the current generation
    ops       \* operations started (bound)

vars == <<cr3, mode, pc, tgt, pair, tlb, rs, ovf, last, userCpu, alive,
          leaked, pte, cow, ref, lock, op, pend, acked, ops>>

TypeOK ==
    /\ cr3 \in [CPUS -> ROOTS \cup {K}]
    /\ mode \in [CPUS -> {"user", "kern", "idle"}]
    /\ pc \in [CPUS -> {"free", "sw_slot", "sw_load", "sw_pub", "op_lock", "op_wait"}]
    /\ tlb \in [CPUS -> SUBSET Entry]
    /\ rs \in [CPUS -> SUBSET ROOTS]
    /\ \A c \in CPUS : Cardinality(rs[c]) <= SLOTS
    /\ ref \in [FRAMES -> 0..Cardinality(ROOTS) + 1]
    /\ lock \in CPUS \cup {None}

Holds(c, r) == ovf[c] \/ r \in rs[c]                         \* rootset::holds

\* X86::is_target under the operation's scope (flush_page_targets).
IsTarget(o, d) ==
    /\ userCpu[d]                                             \* user_only
    /\ IF ROOT_SCOPE /\ o.kind \in {"down", "break"}
       THEN Holds(d, o.root)                                  \* effective_root
       ELSE TRUE

Init ==
    /\ cr3 = [c \in CPUS |-> K]
    /\ mode = [c \in CPUS |-> "idle"]
    /\ pc = [c \in CPUS |-> "free"]
    /\ tgt = [c \in CPUS |-> K]
    /\ pair = [c \in CPUS |-> K]
    /\ tlb = [c \in CPUS |-> {}]
    /\ rs = [c \in CPUS |-> {}]
    /\ ovf = [c \in CPUS |-> FALSE]
    /\ last = [c \in CPUS |-> K]
    /\ userCpu = [c \in CPUS |-> FALSE]
    /\ \E r0 \in ROOTS, f0 \in FRAMES :
         /\ alive = [r \in ROOTS |-> r = r0]
         /\ pte = [r \in ROOTS |-> IF r = r0 THEN [f |-> f0, w |-> TRUE] ELSE NoPte]
         /\ ref = [f \in FRAMES |-> IF f = f0 THEN 1 ELSE 0]
    /\ leaked = [r \in ROOTS |-> FALSE]
    /\ cow = [r \in ROOTS |-> FALSE]
    /\ lock = None
    /\ op = [c \in CPUS |-> [kind |-> "none", root |-> K, child |-> K, old |-> 0]]
    /\ pend = {}
    /\ acked = {}
    /\ ops = 0

Free(c) == mode[c] = "kern" /\ pc[c] = "free"

(* ---------------- hardware ---------------- *)

\* The MMU caches the loaded root's leaf (any mode: user code, kernel usercopy
\* under the kernel PCID, speculative walks while idle).
Fill(c) ==
    /\ cr3[c] # K
    /\ pte[cr3[c]].f # 0
    /\ tlb' = [tlb EXCEPT ![c] = @ \cup
                {[root |-> cr3[c], frame |-> pte[cr3[c]].f, w |-> pte[cr3[c]].w]}]
    /\ UNCHANGED <<cr3, mode, pc, tgt, pair, rs, ovf, last, userCpu, alive,
                   leaked, pte, cow, ref, lock, op, pend, acked, ops>>

(* ---------------- entry / exit (trap.rs, syscall.rs KPTI stubs) ---------------- *)

\* syscall_entry / kpti_enter: load the published kernel CR3 (gs:[48] / slot).
Enter(c) ==
    /\ mode[c] \in {"user", "idle"}
    /\ mode' = [mode EXCEPT ![c] = "kern"]
    /\ cr3' = [cr3 EXCEPT ![c] = IF pair[c] # K THEN pair[c] ELSE @]
    /\ UNCHANGED <<pc, tgt, pair, tlb, rs, ovf, last, userCpu, alive, leaked,
                   pte, cow, ref, lock, op, pend, acked, ops>>

\* sysretq / kpti_iretq / enter_user: load the published user (shadow) CR3.
\* Only an alive root's task returns to Ring 3.
Exit(c) ==
    /\ Free(c)
    /\ pair[c] # K /\ alive[pair[c]]
    /\ mode' = [mode EXCEPT ![c] = "user"]
    /\ cr3' = [cr3 EXCEPT ![c] = pair[c]]
    /\ UNCHANGED <<pc, tgt, pair, tlb, rs, ovf, last, userCpu, alive, leaked,
                   pte, cow, ref, lock, op, pend, acked, ops>>

\* AP park (`sti; hlt` in smp.rs) under whatever root is loaded.
Idle(c) ==
    /\ Free(c)
    /\ mode' = [mode EXCEPT ![c] = "idle"]
    /\ UNCHANGED <<cr3, pc, tgt, pair, tlb, rs, ovf, last, userCpu, alive,
                   leaked, pte, cow, ref, lock, op, pend, acked, ops>>

(* ---------------- switch_pml4 -> write_cr3 -> note_cr3 ---------------- *)

\* note_cr3: USER_CPU, then rootset::note's set_last (first step).
SwBegin(c, r) ==
    /\ Free(c) /\ alive[r] /\ r # cr3[c]
    /\ tgt' = [tgt EXCEPT ![c] = r]
    /\ userCpu' = [userCpu EXCEPT ![c] = TRUE]
    /\ last' = [last EXCEPT ![c] = r]
    /\ pc' = [pc EXCEPT ![c] = "sw_slot"]
    /\ UNCHANGED <<cr3, mode, pair, tlb, rs, ovf, alive, leaked, pte, cow, ref,
                   lock, op, pend, acked, ops>>

\* rootset::note scan + cas_free, or overflow.
SwSlot(c) ==
    /\ pc[c] = "sw_slot"
    /\ IF tgt[c] \in rs[c] THEN UNCHANGED <<rs, ovf>>
       ELSE IF Cardinality(rs[c]) < SLOTS
            THEN /\ rs' = [rs EXCEPT ![c] = @ \cup {tgt[c]}] /\ UNCHANGED ovf
            ELSE /\ ovf' = [ovf EXCEPT ![c] = TRUE] /\ UNCHANGED rs
    /\ pc' = [pc EXCEPT ![c] = "sw_load"]
    /\ UNCHANGED <<cr3, mode, tgt, pair, tlb, last, userCpu, alive, leaked, pte,
                   cow, ref, lock, op, pend, acked, ops>>

\* mov cr3 with PCID|NOFLUSH: cached entries of every PCID survive.
SwLoad(c) ==
    /\ pc[c] = "sw_load"
    /\ cr3' = [cr3 EXCEPT ![c] = tgt[c]]
    /\ pc' = [pc EXCEPT ![c] = "sw_pub"]
    /\ UNCHANGED <<mode, tgt, pair, tlb, rs, ovf, last, userCpu, alive, leaked,
                   pte, cow, ref, lock, op, pend, acked, ops>>

\* publish_cr3_pair (switch_pml4 / sync_cr3_pair).
SwPub(c) ==
    /\ pc[c] = "sw_pub"
    /\ pair' = [pair EXCEPT ![c] = tgt[c]]
    /\ pc' = [pc EXCEPT ![c] = "free"]
    /\ UNCHANGED <<cr3, mode, tgt, tlb, rs, ovf, last, userCpu, alive, leaked,
                   pte, cow, ref, lock, op, pend, acked, ops>>

\* Hypothetical: a CR3 load (and pair publish) that never ran note_cr3.
RawLoad(c, r) ==
    /\ BYPASS
    /\ Free(c) /\ alive[r] /\ r # cr3[c]
    /\ cr3' = [cr3 EXCEPT ![c] = r]
    /\ pair' = [pair EXCEPT ![c] = r]
    /\ userCpu' = [userCpu EXCEPT ![c] = TRUE]
    /\ UNCHANGED <<mode, pc, tgt, tlb, rs, ovf, last, alive, leaked, pte, cow,
                   ref, lock, op, pend, acked, ops>>

(* ---------------- operations that need a shootdown ---------------- *)

FreeFrame == {f \in FRAMES : ref[f] = 0}

\* clone_user_pml4 -> clone_tree (cow_mark parent leaves, cowref::share)
\* -> cow_downgrade_flush (local hw::flush_all + remote round).
ForkDowngrade(c, u) ==
    LET p == cr3[c] IN
    /\ Free(c) /\ ops < MaxOps
    /\ p # K /\ alive[p] /\ pte[p].f # 0
    /\ ~alive[u] /\ ~leaked[u] /\ u # p /\ pte[u].f = 0
    /\ \A i \in CPUS : pc[i] \in {"op_lock", "op_wait"} => u \notin {op[i].root, op[i].child}
    /\ \A d \in CPUS : cr3[d] # u /\ tgt[d] # u
    /\ pte' = [pte EXCEPT ![p] = [f |-> @.f, w |-> FALSE],
                          ![u] = [f |-> pte[p].f, w |-> FALSE]]
    /\ cow' = [cow EXCEPT ![p] = TRUE, ![u] = TRUE]
    /\ ref' = [ref EXCEPT ![pte[p].f] = @ + 1]
    /\ tlb' = [tlb EXCEPT ![c] = {}]
    /\ op' = [op EXCEPT ![c] = [kind |-> "down", root |-> p, child |-> u, old |-> pte[p].f]]
    /\ pc' = [pc EXCEPT ![c] = "op_lock"]
    /\ ops' = ops + 1
    /\ UNCHANGED <<cr3, mode, tgt, pair, rs, ovf, last, userCpu, alive, leaked,
                   lock, pend, acked>>

\* cow_fault: sole mapping left -> re-enable W in place, local flush only.
CowUpgrade(c) ==
    LET r == cr3[c] IN
    /\ Free(c) /\ r # K /\ alive[r]
    /\ pte[r].f # 0 /\ ~pte[r].w /\ cow[r] /\ ref[pte[r].f] = 1
    /\ pte' = [pte EXCEPT ![r] = [f |-> @.f, w |-> TRUE]]
    /\ cow' = [cow EXCEPT ![r] = FALSE]
    /\ tlb' = [tlb EXCEPT ![c] = {e \in @ : e.root # r}]
    /\ UNCHANGED <<cr3, mode, pc, tgt, pair, rs, ovf, last, userCpu, alive,
                   leaked, ref, lock, op, pend, acked, ops>>

\* cow_fault: shared -> copy into a new frame, CAS the leaf, then
\* cow_break_commit -> flush_tlb -> flush_page_root (local dual flush).
CowBreak(c, nf) ==
    LET r == cr3[c] IN
    /\ Free(c) /\ ops < MaxOps /\ r # K /\ alive[r]
    /\ pte[r].f # 0 /\ ~pte[r].w /\ cow[r] /\ ref[pte[r].f] > 1
    /\ nf \in FreeFrame
    /\ pte' = [pte EXCEPT ![r] = [f |-> nf, w |-> TRUE]]
    /\ cow' = [cow EXCEPT ![r] = FALSE]
    /\ ref' = [ref EXCEPT ![nf] = 1]
    /\ tlb' = [tlb EXCEPT ![c] = {e \in @ : e.root # r}]
    /\ op' = [op EXCEPT ![c] = [kind |-> "break", root |-> r, child |-> K, old |-> pte[r].f]]
    /\ pc' = [pc EXCEPT ![c] = "op_lock"]
    /\ ops' = ops + 1
    /\ UNCHANGED <<cr3, mode, tgt, pair, rs, ovf, last, userCpu, alive, leaked,
                   lock, pend, acked>>

\* destroy_user_pml4 of a root no CPU runs: flush_all_cpus_scoped (local
\* hw::flush_all + remote), then free tables/frames and release the PCID.
Teardown(c, r) ==
    /\ Free(c) /\ ops < MaxOps /\ alive[r]
    /\ \A d \in CPUS : cr3[d] # r /\ tgt[d] # r /\ pair[d] # r
    /\ alive' = [alive EXCEPT ![r] = FALSE]
    /\ tlb' = [tlb EXCEPT ![c] = {}]
    /\ op' = [op EXCEPT ![c] = [kind |-> "destroy", root |-> r, child |-> K, old |-> 0]]
    /\ pc' = [pc EXCEPT ![c] = "op_lock"]
    /\ ops' = ops + 1
    /\ UNCHANGED <<cr3, mode, tgt, pair, rs, ovf, last, userCpu, leaked, pte,
                   cow, ref, lock, pend, acked>>

\* acquire_step Acquired + shootdown: publish generation, IPI every target.
Lock(c) ==
    /\ pc[c] = "op_lock" /\ lock = None
    /\ lock' = c
    /\ pend' = pend \cup {d \in CPUS \ {c} : IsTarget(op[c], d)}
    /\ acked' = {}
    /\ pc' = [pc EXCEPT ![c] = "op_wait"]
    /\ UNCHANGED <<cr3, mode, tgt, pair, tlb, rs, ovf, last, userCpu, alive,
                   leaked, pte, cow, ref, op, ops>>

Finish(c, ok) ==
    LET o == op[c] IN
    /\ pc' = [pc EXCEPT ![c] = "free"]
    /\ lock' = None
    /\ op' = [op EXCEPT ![c] = [kind |-> "none", root |-> K, child |-> K, old |-> 0]]
    /\ CASE o.kind = "down" ->
              IF ok THEN /\ alive' = [alive EXCEPT ![o.child] = TRUE]   \* register_user_root
                         /\ UNCHANGED <<pte, ref, leaked>>
              ELSE \* fork fails: destroy the child (its frame reference)
                   /\ pte' = [pte EXCEPT ![o.child] = NoPte]
                   /\ ref' = [ref EXCEPT ![o.old] = @ - 1]
                   /\ UNCHANGED <<alive, leaked>>
         [] o.kind = "break" ->
              IF ok THEN /\ ref' = [ref EXCEPT ![o.old] = @ - 1]       \* dealloc old
                         /\ UNCHANGED <<pte, alive, leaked>>
              ELSE UNCHANGED <<pte, ref, alive, leaked>>               \* COW_LEAKED_FRAMES
         [] o.kind = "destroy" ->
              IF ok THEN /\ ref' = [ref EXCEPT ![pte[o.root].f] = @ - 1]
                         /\ pte' = [pte EXCEPT ![o.root] = NoPte]
                         /\ UNCHANGED <<alive, leaked>>
              ELSE /\ leaked' = [leaked EXCEPT ![o.root] = TRUE]       \* keeps PCID
                   /\ UNCHANGED <<pte, ref, alive>>

\* all_acked: re-evaluates is_target at every spin.
Complete(c) ==
    /\ pc[c] = "op_wait"
    /\ \A d \in CPUS \ {c} : IsTarget(op[c], d) => d \in acked
    /\ Finish(c, TRUE)
    /\ UNCHANGED <<cr3, mode, tgt, pair, tlb, rs, ovf, last, userCpu, cow, pend,
                   acked, ops>>

GiveUp(c) ==
    /\ TIMEOUT /\ pc[c] = "op_wait"
    /\ Finish(c, FALSE)
    /\ UNCHANGED <<cr3, mode, tgt, pair, tlb, rs, ovf, last, userCpu, cow, pend,
                   acked, ops>>

\* handle_ipi (Ring 3 or `sti; hlt`) or the would-be initiator's
\* acquire_step answer: kpti_enter loads kcr3, adopt_kernel_root for a
\* never-user CPU, respond = flush everything + rootset::prune + ack.
Respond(c) ==
    /\ c \in pend
    /\ mode[c] \in {"user", "idle"} \/ pc[c] = "op_lock"
    /\ LET cur == IF ~userCpu[c] THEN K
                  ELSE IF mode[c] = "user" /\ pair[c] # K THEN pair[c] ELSE cr3[c]
       IN /\ cr3' = [cr3 EXCEPT ![c] = cur]
          /\ rs' = [rs EXCEPT ![c] = {x \in {cur, last[c]} : x # K}]
    /\ tlb' = [tlb EXCEPT ![c] = {}]
    /\ ovf' = [ovf EXCEPT ![c] = FALSE]
    /\ pend' = pend \ {c}
    /\ acked' = acked \cup {c}
    /\ UNCHANGED <<mode, pc, tgt, pair, last, userCpu, alive, leaked, pte, cow,
                   ref, lock, op, ops>>

Next ==
    \E c \in CPUS :
        \/ Fill(c) \/ Enter(c) \/ Exit(c) \/ Idle(c)
        \/ SwSlot(c) \/ SwLoad(c) \/ SwPub(c)
        \/ \E r \in ROOTS : SwBegin(c, r) \/ RawLoad(c, r) \/ ForkDowngrade(c, r) \/ Teardown(c, r)
        \/ CowUpgrade(c)
        \/ \E f \in FRAMES : CowBreak(c, f)
        \/ Lock(c) \/ Complete(c) \/ GiveUp(c) \/ Respond(c)

Spec == Init /\ [][Next]_vars

Symm == Permutations(CPUS) \cup Permutations(ROOTS) \cup Permutations(FRAMES)

(* ---------------- properties ---------------- *)

\* A shootdown covering entry e's root is still in flight (the change that
\* made e stale has not been reported complete).
InFlight(e) ==
    \E i \in CPUS : pc[i] \in {"op_lock", "op_wait"} /\ op[i].root = e.root

\* MAIN: once a downgrade / break / teardown completed, no CPU can use a
\* writable translation unless it maps the root's current frame and that
\* frame is exclusively owned (ref 1). A stale W entry over a sole-owner
\* leaf still marked FLAG_COW (a failed fork dropped the child) writes only
\* the root's own frame, exactly what CowUpgrade would allow.
NoStaleWritable ==
    \A c \in CPUS : \A e \in tlb[c] :
        e.w => \/ /\ alive[e.root] /\ pte[e.root].f = e.frame
                  /\ ref[e.frame] = 1
               \/ leaked[e.root]   \* unacked teardown: tables, frames, PCID never reused
               \/ InFlight(e)

\* No cached translation of a frame the allocator may hand out again.
NoUseAfterFree ==
    \A c \in CPUS : \A e \in tlb[c] : ref[e.frame] > 0 \/ InFlight(e)

\* Kani's prove_root_scope_skip_is_sound invariant: a CPU that may cache
\* translations of r (loaded or tagged in its TLB) holds r in its root set.
RootsetSound ==
    \A c \in CPUS : \A r \in ROOTS :
        (cr3[c] = r \/ \E e \in tlb[c] : e.root = r) => Holds(c, r)

=============================================================================

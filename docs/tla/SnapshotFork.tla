---------------------------- MODULE SnapshotFork ----------------------------
(***************************************************************************)
(* Live snapshot FREEZE / THAW (fork-from-snapshot) of a process that maps  *)
(* an anonymous MAP_SHARED object (wolf's 771c7fd design, shm_anon.rs +    *)
(* live_snapshot.rs), plus the CLOCK_MONOTONIC resync and the CSPRNG      *)
(* re-seed every thawed or forked context gets before Ring 3.              *)
(* Derived from crates/kernel/src/linux_abi/tasks/live_snapshot.rs at      *)
(* 8924376; the action -> code mapping table is in docs/tla/README.md.     *)
(*                                                                         *)
(* One page of one object per role. "live" is the object the freezer F,   *)
(* a parked process P and an unrelated process R share (fork inherits a   *)
(* MAP_SHARED mapping); "snap" is the snapshot's copy (ShmObject::snapshot *)
(* shares frames, HELD counts them); "clone" is the thawed copy that the  *)
(* clone C maps. TLB effects are covered by TlbShootdown.tla: here a      *)
(* protect_range is complete when its action finishes.                     *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    FRAMES,         \* physical frames (model values)
    MaxVal,         \* bound on page contents (stores)
    MaxTime,        \* bound on the monotonic clock
    ATOMIC_FREEZE,  \* candidate fix: protect every mapper and take the
                    \* snapshot's HELD reference in one step under the
                    \* object's page lock (code: two steps, SCHED dropped between)
    SKIP_RESEED     \* mutation: capture() does not re-seed

None == "none"
NoLeaf == [f |-> None, w |-> FALSE]
Procs == {"F", "P", "R"}          \* live mappers of the "live" object
CloneSeq == <<"C1", "C2">>        \* thaws per snapshot (2)
CObj == [c \in {"C1", "C2"} |-> IF c = "C1" THEN "O1" ELSE "O2"]
Ctx == Procs \cup {"tmpl", "C1", "C2"}

VARIABLES
    val,      \* frame -> contents
    held,     \* frame -> references (live object page, snapshot, clones)
    page,     \* object -> its frame (None before it exists)
    leaf,     \* context -> [f, w] leaf for its object's page, or None
    rstate,   \* P, R -> "run" | "park" (F is the caller, in FREEZE)
    phase,    \* freeze progress: "idle" | "protected" | "frozen"
    frozenVal,\* value of the page at the freeze point
    now,      \* kernel CLOCK_MONOTONIC
    lag,      \* context -> mono_lag
    frozenNs, \* snapshot frozen_mono_ns
    tmplLag,  \* template mono_lag
    thawView, \* clone -> its MONOTONIC at thaw (for the resume check)
    rng,      \* context -> CSPRNG state (fresh entropy ids)
    entropy,  \* next hardware entropy draw
    nClones   \* clones created

vars == <<val, held, page, leaf, rstate, phase, frozenVal, now, lag, frozenNs,
          tmplLag, thawView, rng, entropy, nClones>>

Objs == {"live", "snap", "O1", "O2"}
ObjOf(c) == IF c \in Procs THEN "live" ELSE CObj[c]
Thawed == {CloneSeq[i] : i \in 1..nClones}
Mappers == Procs \cup Thawed

Init ==
    \E f0 \in FRAMES :
        /\ val = [f \in FRAMES |-> 0]
        /\ held = [f \in FRAMES |-> IF f = f0 THEN 1 ELSE 0]
        /\ page = [o \in Objs |-> IF o = "live" THEN f0 ELSE None]
        /\ leaf = [c \in Ctx |-> IF c \in Procs THEN [f |-> f0, w |-> TRUE] ELSE NoLeaf]
        /\ rstate = [p \in {"P", "R"} |-> IF p = "P" THEN "park" ELSE "run"]
        /\ phase = "idle"
        /\ frozenVal = 0
        /\ now = 1
        /\ lag = [c \in Ctx |-> 0]
        /\ frozenNs = 0 /\ tmplLag = 0
        /\ thawView = [i \in 1..2 |-> 0]
        /\ entropy = 4
        /\ nClones = 0

\* Processes forked from one another before the model starts: give F, P, R
\* distinct streams as spawn_child_context did (entropy 1..3).
InitRng == rng = [c \in Ctx |-> CASE c = "F" -> 1 [] c = "P" -> 2 [] c = "R" -> 3 [] OTHER -> 0]

\* F is inside the FREEZE syscall from Protect until it returns.
Running(c) == \/ c = "F" /\ phase # "protected"
              \/ c \in {"P", "R"} /\ rstate[c] = "run"
              \/ c \in Thawed

(* ---------------- user stores and the shm fault path ---------------- *)

\* A store through a writable leaf changes the frame in place.
Store(c) ==
    /\ c \in Mappers /\ Running(c)
    /\ leaf[c].w
    /\ val[leaf[c].f] < MaxVal
    /\ val' = [val EXCEPT ![leaf[c].f] = @ + 1]
    /\ UNCHANGED <<held, page, leaf, rstate, phase, frozenVal, now, lag, frozenNs,
                   tmplLag, thawView, rng, entropy, nClones>>

\* shm_anon write fault: a page another holder shares (HELD > 1) is copied
\* into a fresh frame owned by the object; otherwise mapped writable.
\* Other mappers' leaves to the old frame are unmapped (they refault).
WriteFault(c) ==
    LET o == ObjOf(c) IN
    LET f == page[o] IN
    /\ c \in Mappers /\ Running(c)
    /\ ~leaf[c].w
    /\ IF held[f] > 1
       THEN \E nf \in FRAMES :
              /\ held[nf] = 0
              /\ val' = [val EXCEPT ![nf] = val[f]]
              /\ held' = [held EXCEPT ![f] = @ - 1, ![nf] = 1]
              /\ page' = [page EXCEPT ![o] = nf]
              /\ leaf' = [d \in Ctx |->
                    IF d = c THEN [f |-> nf, w |-> TRUE]
                    ELSE IF d \in Mappers /\ ObjOf(d) = o /\ leaf[d].f = f
                         THEN NoLeaf ELSE leaf[d]]
       ELSE /\ leaf' = [leaf EXCEPT ![c] = [f |-> f, w |-> TRUE]]
            /\ UNCHANGED <<val, held, page>>
    /\ UNCHANGED <<rstate, phase, frozenVal, now, lag, frozenNs, tmplLag,
                   thawView, rng, entropy, nClones>>

\* P / R are scheduled in / out on other CPUs (s.running vs s.parked);
\* not while FREEZE holds SCHED (inside the atomic Protect step).
Sched(p) ==
    /\ rstate' = [rstate EXCEPT ![p] = IF @ = "run" THEN "park" ELSE "run"]
    /\ UNCHANGED <<val, held, page, leaf, phase, frozenVal, now, lag, frozenNs,
                   tmplLag, thawView, rng, entropy, nClones>>

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<val, held, page, leaf, rstate, phase, frozenVal, lag, frozenNs,
                   tmplLag, thawView, rng, entropy, nClones>>

(* ---------------- freeze (live_snapshot::freeze) ---------------- *)

\* protect_shm(cur, s.parked): write-protect every mapping of the object in
\* the caller and in every *parked* process, under SCHED. A mapper running
\* on another CPU is not in s.parked.
Protect ==
    /\ phase = "idle" /\ ~ATOMIC_FREEZE
    /\ LET covered == {"F"} \cup {p \in {"P", "R"} : rstate[p] = "park"}
       IN leaf' = [c \in Ctx |-> IF c \in covered
                                  THEN [leaf[c] EXCEPT !.w = FALSE] ELSE leaf[c]]
    /\ phase' = "protected"
    /\ UNCHANGED <<val, held, page, rstate, frozenVal, now, lag, frozenNs,
                   tmplLag, thawView, rng, entropy, nClones>>

\* Candidate fix: under the object's page lock (which the fault path takes),
\* write-protect every mapper, running or parked (protect_range +
\* shootdown), then take the snapshot reference before unlocking.
AtomicFreeze ==
    /\ phase = "idle" /\ ATOMIC_FREEZE
    /\ leaf' = [c \in Ctx |-> IF c \in Procs THEN [leaf[c] EXCEPT !.w = FALSE] ELSE leaf[c]]
    /\ page' = [page EXCEPT !["snap"] = page["live"]]
    /\ held' = [held EXCEPT ![page["live"]] = @ + 1]
    /\ frozenVal' = val[page["live"]]
    /\ frozenNs' = now
    /\ tmplLag' = lag["F"]
    /\ rng' = [rng EXCEPT !["tmpl"] = IF SKIP_RESEED THEN rng["F"] ELSE entropy]
    /\ entropy' = entropy + 1
    /\ phase' = "frozen"
    /\ UNCHANGED <<val, rstate, now, lag, thawView, nClones>>

\* capture(cur) (re-seeds via spawn_child_context), snapshot_shm (share the
\* page: HELD+1), frozen_mono_ns = t0, insert into SNAPSHOTS.
Snap ==
    /\ phase = "protected"
    /\ page' = [page EXCEPT !["snap"] = page["live"]]
    /\ held' = [held EXCEPT ![page["live"]] = @ + 1]
    /\ frozenVal' = val[page["live"]]
    /\ frozenNs' = now
    /\ tmplLag' = lag["F"]
    /\ rng' = [rng EXCEPT !["tmpl"] = IF SKIP_RESEED THEN rng["F"] ELSE entropy]
    /\ entropy' = entropy + 1
    /\ phase' = "frozen"
    /\ UNCHANGED <<val, leaf, rstate, now, lag, thawView, nClones>>

(* ---------------- thaw (live_snapshot::thaw) ---------------- *)

\* clone_space + capture(src) (re-seed) + thaw_mono_lag + snapshot_shm of
\* the snapshot's object for the clone tree.
Thaw ==
    /\ phase = "frozen" /\ nClones < 2
    /\ LET i == nClones + 1
           c == CloneSeq[i]
           l == tmplLag + (now - frozenNs)          \* clock::thaw_mono_lag
       IN /\ page' = [page EXCEPT ![CObj[c]] = page["snap"]]
          /\ held' = [held EXCEPT ![page["snap"]] = @ + 1]
          /\ lag' = [lag EXCEPT ![c] = l]
          /\ thawView' = [thawView EXCEPT ![i] = now - l]
          /\ rng' = [rng EXCEPT ![c] = IF SKIP_RESEED THEN rng["tmpl"] ELSE entropy]
          /\ leaf' = [leaf EXCEPT ![c] = NoLeaf]
          /\ nClones' = i
    /\ entropy' = entropy + 1
    /\ UNCHANGED <<val, rstate, phase, frozenVal, now, frozenNs, tmplLag>>

Next ==
    \/ \E c \in Ctx : Store(c) \/ WriteFault(c)
    \/ \E p \in {"P", "R"} : Sched(p)
    \/ Tick \/ Protect \/ Snap \/ AtomicFreeze \/ Thaw

Spec == Init /\ InitRng /\ [][Next]_vars

(* ---------------- properties ---------------- *)

\* A frozen snapshot is immutable: its page still holds the freeze-time bytes
\* (so every thaw starts from them).
SnapshotImmutable == phase = "frozen" => val[page["snap"]] = frozenVal

\* A clone never sees the live tree's later stores and vice versa: no two
\* objects with different owners share a writable leaf's frame.
NoSharedWritable ==
    \A c, d \in Mappers :
        (ObjOf(c) # ObjOf(d) /\ leaf[c].w /\ leaf[d].f # None)
            => leaf[c].f # leaf[d].f

\* Clocks: a clone resumes exactly at the MONOTONIC its source had at freeze.
ThawResumesExactly ==
    \A i \in 1..nClones : thawView[i] = frozenNs - tmplLag

\* Every context that can reach Ring 3 has its own CSPRNG stream, and none
\* replays the frozen template's stream.
DistinctRng ==
    /\ \A c, d \in Mappers : c # d => rng[c] # rng[d]
    /\ phase = "frozen" => \A c \in Thawed : rng[c] # rng["tmpl"]

\* MONOTONIC of every context never goes backward (action property).
MonoNeverBack ==
    [][\A c \in Mappers : now' - lag'[c] >= now - lag[c]]_vars

=============================================================================

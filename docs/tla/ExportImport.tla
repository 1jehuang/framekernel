---------------------------- MODULE ExportImport ----------------------------
(***************************************************************************)
(* Cross-machine snapshot EXPORT / IMPORT and file ROLLBACK, derived from   *)
(* live_snapshot/image_io.rs (export, import_inner, seal_key, state_blob,  *)
(* apply_state), snapshot_seal.rs (seal/open) and live_snapshot.rs         *)
(* (rollback_files) at 8924376, against the v1 rule in                    *)
(* docs/design/shared-file-mmap.md section 7: a rollback that changes a    *)
(* file with a live writable shared mapping returns EBUSY.                 *)
(* Mapping table: docs/tla/README.md.                                      *)
(*                                                                         *)
(* Each machine runs one kernel session = one tenant (seal_key: "one       *)
(* session per boot is one tenant"). An image is a sealed record; the     *)
(* network adversary can replay any image to any machine and flip its     *)
(* body, but cannot compute an HMAC under a key it does not hold.         *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    HOST_KEY,       \* firmware RkSnapKey present (else a random per-boot key)
    SHARED_HOST_KEY,\* one RkSnapKey for every tenant's hosts (else one per tenant)
    ENFORCE_EBUSY,  \* rollback_files applies the design's EBUSY rule
    MaxView,        \* bound on frozen MONOTONIC views
    MaxData,        \* bound on file contents (digests)
    MaxSnaps,       \* bound on live snapshots (MAX_SNAPSHOTS)
    MaxNet          \* bound on images the adversary holds

None == "none"
\* Two boots of tenant t1 (the cross-machine move) and one boot of t2.
MACHINES == {"m1", "m2", "m3"}
TenantOf == [m \in MACHINES |-> IF m = "m3" THEN "t2" ELSE "t1"]
DEFAULT_TENANT == <<"default">>
NoObj == [live |-> FALSE, data |-> 0, orphan |-> FALSE]

\* seal_key(): (key, tenant id) of machine m.
\*  - host key: tenant_key(host, DEFAULT_TENANT), tenant id DEFAULT_TENANT.
\*  - no host key: random key, random tenant id, both fresh per boot.
KeyOf(m) == IF HOST_KEY
            THEN IF SHARED_HOST_KEY THEN <<"hk", "all", DEFAULT_TENANT>>
                 ELSE <<"hk", TenantOf[m], DEFAULT_TENANT>>  \* provisioned per tenant
            ELSE <<"boot", m>>
SealTenant(m) == IF HOST_KEY THEN DEFAULT_TENANT ELSE <<"rnd", m>>

VARIABLES
    file,     \* machine -> payload digest of the one file /w
    snaps,    \* set of live snapshots [m, view, fd, shm, origin]
    net,      \* images in flight [key, tenant, macOk, body]
    imported, \* set of [m, body, view] successful IMPORTs
    obj,      \* machine -> live writable MAP_SHARED object of /w or None
    lastRb    \* result of the last rollback_files: [m, rc]

vars == <<file, snaps, net, imported, obj, lastRb>>

Body == [origin : {TenantOf[m] : m \in MACHINES}, view : 0..MaxView,
         fd : 0..MaxData, shm : BOOLEAN]

Init ==
    /\ file = [m \in MACHINES |-> 0]
    /\ snaps = {}
    /\ net = {}
    /\ imported = {}
    /\ obj = [m \in MACHINES |-> NoObj]
    /\ lastRb = [m |-> "none", rc |-> "none"]

(* ---------------- local state changes ---------------- *)

\* write(2) / msync writeback: the file's payload changes. With a live object
\* the frames stay authoritative (refresh / writeback keep them equal).
Write(m) ==
    /\ file[m] < MaxData
    /\ file' = [file EXCEPT ![m] = @ + 1]
    /\ obj' = IF obj[m].live /\ ~obj[m].orphan
              THEN [obj EXCEPT ![m] = [@ EXCEPT !.data = file[m] + 1]]
              ELSE obj
    /\ UNCHANGED <<snaps, net, imported, lastRb>>

\* mmap(MAP_SHARED, PROT_WRITE) of /w: shm_file::get_or_create.
MapShared(m) ==
    /\ ~obj[m].live
    /\ obj' = [obj EXCEPT ![m] = [live |-> TRUE, data |-> file[m], orphan |-> FALSE]]
    /\ UNCHANGED <<file, snaps, net, imported, lastRb>>

\* Last munmap / exit: writeback, object dropped from REG.
Unmap(m) ==
    /\ obj[m].live
    /\ obj' = [obj EXCEPT ![m] = NoObj]
    /\ UNCHANGED <<file, snaps, net, imported, lastRb>>

\* FREEZE: vfs.snapshot() writes back every live object first; shm = the
\* frozen process maps MAP_SHARED memory (file_shm / has_shm).
Freeze(m, v, s) ==
    /\ Cardinality(snaps) < MaxSnaps
    /\ snaps' = snaps \cup {[m |-> m, view |-> v, fd |-> file[m], shm |-> s,
                             origin |-> TenantOf[m]]}
    /\ UNCHANGED <<file, net, imported, obj, lastRb>>

(* ---------------- EXPORT / transfer / IMPORT ---------------- *)

\* export(): owner checked by SNAPSHOTS lookup; shared memory -> EINVAL;
\* state_blob records the boot-independent view (frozen - lag); sealed.
Export(sn) ==
    /\ sn \in snaps /\ ~sn.shm /\ Cardinality(net) < MaxNet
    /\ net' = net \cup {[key |-> KeyOf(sn.m), tenant |-> SealTenant(sn.m), macOk |-> TRUE,
                         body |-> [origin |-> sn.origin, view |-> sn.view,
                                   fd |-> sn.fd, shm |-> FALSE]]}
    /\ UNCHANGED <<file, snaps, imported, obj, lastRb>>

\* Adversary: alter any body field of an image it saw; the tag no longer
\* matches (it never holds a seal key).
Tamper(im, b) ==
    /\ im \in net /\ b \in Body /\ b # im.body /\ Cardinality(net) < MaxNet
    /\ net' = net \cup {[im EXCEPT !.body = b, !.macOk = FALSE]}
    /\ UNCHANGED <<file, snaps, imported, obj, lastRb>>

\* Adversary: re-label the trailing tenant id (it is outside the body but
\* inside the MAC input).
Relabel(im, t) ==
    /\ im \in net /\ t # im.tenant /\ Cardinality(net) < MaxNet
    /\ net' = net \cup {[im EXCEPT !.tenant = t, !.macOk = FALSE]}
    /\ UNCHANGED <<file, snaps, imported, obj, lastRb>>

\* import_inner on machine m: snapshot_seal::open (MAC under m's key, then
\* tenant id == m's), decode/validate, file digests must match m's VFS,
\* REALTIME resync, apply_state: mono_lag = now - view, so the clone's
\* MONOTONIC continues from its frozen view.
Import(m, im) ==
    /\ im \in net
    /\ im.macOk /\ im.key = KeyOf(m)      \* BadMac -> EINVAL
    /\ im.tenant = SealTenant(m)          \* WrongTenant -> EPERM
    /\ ~im.body.shm
    /\ im.body.fd = file[m]               \* digest mismatch -> EINVAL
    /\ Cardinality(snaps) < MaxSnaps       \* MAX_SNAPSHOTS
    /\ imported' = imported \cup {[m |-> m, body |-> im.body, view |-> im.body.view]}
    /\ snaps' = snaps \cup {[m |-> m, view |-> im.body.view, fd |-> im.body.fd,
                             shm |-> FALSE, origin |-> im.body.origin]}
    /\ UNCHANGED <<file, net, obj, lastRb>>

(* ---------------- ROLLBACK (rollback_files) ---------------- *)

\* vfs.rollback(&snap.vfs): the path gets the frozen payload. An open inode
\* the rollback takes away is kept by its holders (CowFs::rollback "held"),
\* so a live object whose file changes is left on an orphan: its frames no
\* longer are the file at the path. v1 rule: EBUSY instead.
Rollback(sn) ==
    LET m == sn.m IN
    /\ sn \in snaps
    /\ IF ENFORCE_EBUSY /\ obj[m].live /\ ~obj[m].orphan /\ sn.fd # file[m]
       THEN /\ lastRb' = [m |-> m, rc |-> "EBUSY"]
            /\ UNCHANGED <<file, obj>>
       ELSE /\ file' = [file EXCEPT ![m] = sn.fd]
            /\ obj' = IF obj[m].live /\ sn.fd # file[m]
                      THEN [obj EXCEPT ![m] = [@ EXCEPT !.orphan = TRUE]]
                      ELSE obj
            /\ lastRb' = [m |-> m, rc |-> "ok"]
    /\ UNCHANGED <<snaps, net, imported>>

Next ==
    \/ \E m \in MACHINES : Write(m) \/ MapShared(m) \/ Unmap(m)
    \/ \E m \in MACHINES, v \in 0..MaxView, s \in BOOLEAN : Freeze(m, v, s)
    \/ \E sn \in snaps : Export(sn) \/ Rollback(sn)
    \/ \E im \in net : \/ \E b \in Body : Tamper(im, b)
                       \/ \E t \in {SealTenant(m) : m \in MACHINES} : Relabel(im, t)
                       \/ \E m \in MACHINES : Import(m, im)

Spec == Init /\ [][Next]_vars

(* ---------------- properties ---------------- *)

\* An image only ever imports into the tenant that exported it.
NoCrossTenantImport == \A r \in imported : r.body.origin = TenantOf[r.m]

\* An imported snapshot is exactly some honestly exported snapshot.
\* (Only Export creates macOk images: the adversary holds no key.)
ImportIntegrity ==
    \A r \in imported : \E im \in net : im.macOk /\ im.body = r.body

\* Imported clones resume at their frozen MONOTONIC view, on any boot.
ImportClockResumes == \A r \in imported : r.view = r.body.view

\* Shared shared-memory snapshots never leave the machine.
NoShmExport == \A im \in net : im.macOk => ~im.body.shm

\* Design section 7: after a successful rollback a live writable shared
\* mapping of /w is still the file at /w (never silently diverges).
NoDivergedMapping == \A m \in MACHINES : obj[m].live => ~obj[m].orphan

=============================================================================

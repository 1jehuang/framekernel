# Regular-file transfer cursors: open concurrency decision

At `2f5497f0`, the ordinary current-position write path holds the open file
description's `FileOff` lock across position selection, publication and cursor
update. `sys_copy_file_range` instead samples implicit positions, calls
`splice_file`, and updates the descriptors afterwards. `sys_sendfile` also
updates positions after `splice_file` returns. Single-call tests passing does
not establish that these multi-step operations serialize with another writer.

## What the existing test establishes

`crates/usertest/shared_fd_cursor.c` runs on native Linux and in the guest. A
same-file copy through duplicate descriptors with an explicit source position
and a disjoint implicit destination advances the shared cursor once. An
overlapping copy returns `EINVAL` without changing the file or either position.
Neither operation has a competing transfer. In particular, *overlapping byte
ranges within one call* and *two calls competing for the same offset* are
different cases.

## Implemented subset: positioned source, implicit destination

At `42694c8d`, `copy_file_range` takes the destination open-description lock
before overlap validation and holds it through successful cursor update when
the source has an explicit offset and the destination uses its shared cursor.
The earlier guest retained only 4,215 of 8,192 distinct records. Two fresh
two-vCPU boots of the fixed EFI each retained all 8,192 records, none torn;
both final cursors were 65,536. A third boot passed the existing short-copy,
EOF, duplicate-fd and overlap-refusal fixture. These are sampled executions.

## Remaining proposed guest guarantee

For regular-file transfers using an implicit position, serialize selection and
successful advancement with other operations on the same open description.
If adopted, test the following separately:

- Two transfers with explicit source ranges and one implicit destination must
  produce both records, in either order, with size and cursor equal to their
  combined lengths. Use this as a guest policy test, **not** an exact Linux
  differential oracle for the competing case.
- Serialize a transfer against `lseek` and ordinary writes on a duplicate fd;
  final data and offsets must correspond to one of the permitted serial orders.
- For two implicit positions, cover distinct open descriptions used in reverse
  order and a duplicated descriptor referring to one description. If locking
  both, order by description identity, not fd number, and acquire an aliased
  lock only once. Distinct descriptions of the same inode are not one cursor.
- Preserve the existing short-copy, EOF and overlap-refusal checks. Exercise
  explicit-offset copyout faults separately: a failure reporting a position
  to userspace is not evidence that a write already published was rolled back.

Do not extend regular-file locking mechanically to the pipe/socket branch of
`splice_file`: it calls `write_fd` and has different progress and short-write
semantics. Other offset combinations and `sendfile` still require separate work.

## Shared input with positioned output

At `c5be5762`, two forked callers read one shared input cursor into disjoint
explicit output ranges. The `--shared-input` fixture wrote 65,536 bytes on
both kernels. On `42694c8d`, 34 of the 8,192 distinct records were missing;
on two boots of `c5be5762` every record appeared once and both source aliases
ended at 65,536. File size alone did not detect the lost source advancement.

## Both positions implicit

`2bd17e2f` acquires the distinct open-description locks in identity order
and acquires a duplicated description only once. On a two-vCPU guest,
`--both-implicit` copied 8,192 distinct records without loss or tearing;
all four observed positions ended at 65,536. Both one-implicit modes and
the single-call cursor fixture passed on the same EFI. This run used
distinct source and destination files in one direction; it does not test
opposite-direction acquisition or establish `sendfile` behavior.

`crates/usertest/reversed_copy.c` exercises the opposite order: the parent
copies A to B while the child copies B to A using the same two open file
descriptions. In three two-vCPU boots, each of the 1,024 calls returned 8,
the child exited normally, and both positions ended at 8,192. Three native
Linux trials also completed the calls but ended below 8,192. The exact-offset
assertion is a guest policy check, not a native Linux conformance requirement.
This tests bounded progress in the observed runs, not all thread schedules.

## Regular-file `sendfile`

`3b5176a` uses the same open-description lock order for a regular-file
output. With an explicit input offset it locks only the output cursor. The
pipe/socket write path does not acquire these locks. In two-vCPU boots, the
same static fixture on the earlier EFI missed 146 of 8,192 positioned-source
records and 321 implicit-source records. On the candidate EFI both modes
produced 65,536 bytes with every record present exactly once and none torn.
The short/EOF suite and dual-implicit `copy_file_range` regression passed on
that EFI as well. The fixture is diagnostic: check the record counts, not
just its process exit status. These results say nothing about contention
against pipe or socket writes.

Append `--strict` to any `contended_copy` mode for guest acceptance. The
fixture then exits nonzero unless the size, record counts and both processes’
source and destination positions match. Explicit source positions leave the
shared source cursor at a distinct sentinel (7); an explicit destination
leaves its cursor at zero. Without `--strict` the native run remains a
characterization. All five strict modes passed in one two-vCPU boot of
`3b5176a`; the same binary on the pre-sendfile-fix EFI rejected positioned
`sendfile` with 105 missing records and exit status 1.

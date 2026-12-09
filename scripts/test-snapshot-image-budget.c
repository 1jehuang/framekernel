#include "snapshot_image_budget.h"
#include <assert.h>
#include <stdio.h>

static unsigned char image[SNAP_TOTAL_LIMIT + 1];
static size_t pos, length_at;
static void word(uint64_t v) { memcpy(image + pos, &v, 8); pos += 8; }
static size_t fixture(size_t process, size_t workspace) {
    assert(process >= 136 && workspace >= 4 && process + workspace <= sizeof image);
    pos = 0;
    memcpy(image, "RKSNAP\0\4", 8); pos += 8;
    word(0); word(0); word(0); /* time, bodies, files */
    word(1); word(UINT64_MAX); word(1); word(1); /* process with one blob */
    word(process - 136); pos += process - 136;
    word(0); word(0); /* vmas, pages */
    length_at = pos; word(workspace);
    memcpy(image + pos, "VFD3", 4); pos += workspace + 40;
    assert(pos == process + workspace);
    return pos;
}
static void check(size_t p, size_t w, int expected) {
    size_t measured = 0, n = fixture(p, w);
    assert(snapshot_image_budget(image, n, &measured) == expected);
    if (expected) assert(measured == w && n - measured == p);
}
int main(void) {
    check(1649217, 5201838, 1); /* measured pinned dimensions, synthetic bytes */
    check(SNAP_PROCESS_LIMIT - 1, 4, 1);
    check(SNAP_PROCESS_LIMIT, 4, 0);
    check(136, SNAP_WORKSPACE_LIMIT, 1);
    check(136, SNAP_WORKSPACE_LIMIT + 1, 0);
    check(1u << 20, SNAP_WORKSPACE_LIMIT, 1);
    check((1u << 20) + 1, SNAP_WORKSPACE_LIMIT, 0);
    size_t n = fixture(SNAP_PROCESS_LIMIT, 4096), w = 0;
    pos = length_at; word(4097); /* inflate deduction enough to mask failure */
    assert(!snapshot_image_budget(image, n, &w));
    pos = length_at; word(UINT64_MAX);
    assert(!snapshot_image_budget(image, n, &w));
    n = fixture(136, 4096);
    assert(!snapshot_image_budget(image, n - 1, &w)); /* short seal */
    assert(!snapshot_image_budget(image, n + 1, &w)); /* unaccounted byte */
    puts("PASS: pinned dimensions, three independent boundaries, forged lengths, short/long trailer");
}

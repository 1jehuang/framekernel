#ifndef SNAPSHOT_IMAGE_BUDGET_H
#define SNAPSHOT_IMAGE_BUDGET_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Fixture budgets, not format or syscall limits. The old process budget
 * still includes framing and the seal. The recorded source-workspace image
 * used 5,201,838 workspace bytes and 6,851,055 total bytes. */
#define SNAP_PROCESS_LIMIT (2u << 20)
#define SNAP_WORKSPACE_LIMIT (6u << 20)
#define SNAP_TOTAL_LIMIT (7u << 20)
struct snap_cursor { const unsigned char *p; size_t left; };
static inline int snap_skip(struct snap_cursor *c, uint64_t n) {
    if (n > c->left) return 0;
    c->p += n;
    c->left -= n;
    return 1;
}
/* Guest and replay both target little-endian x86_64. */
static inline int snap_word(struct snap_cursor *c, uint64_t *v) {
    if (c->left < 8) return 0;
    memcpy(v, c->p, 8);
    return snap_skip(c, 8);
}
static inline int snap_blob(struct snap_cursor *c) {
    uint64_t n;
    return snap_word(c, &n) && snap_skip(c, n);
}
/* Walk emit()'s v4 records from the front. A magic-looking string or length
 * inside an opaque process blob must never become a workspace deduction.
 * RK_IMPORT separately verifies the MAC and semantic record contents. */
static inline int snapshot_image_budget(const unsigned char *img, size_t n, size_t *workspace) {
    if (n < 48 || n > SNAP_TOTAL_LIMIT || memcmp(img, "RKSNAP\0\4", 8)) return 0;
    struct snap_cursor c = {img + 8, n - 48}; /* exclude magic and 40-byte seal */
    uint64_t k, procs, len;
    if (!snap_skip(&c, 8) || !snap_word(&c, &k) || k > c.left / 4128 ||
        !snap_skip(&c, k * 4128) || !snap_word(&c, &k)) return 0;
    while (k--) if (!snap_blob(&c) || !snap_skip(&c, 32)) return 0;
    if (!snap_word(&c, &procs) || procs != 1) return 0; /* this fixture */
    if (!snap_skip(&c, 16) || !snap_word(&c, &k)) return 0;
    while (k--) if (!snap_blob(&c)) return 0;
    if (!snap_word(&c, &k)) return 0;
    while (k--) {
        if (!snap_skip(&c, 24) || !c.left) return 0;
        unsigned tag = *c.p;
        snap_skip(&c, 1);
        if (tag > 1 || (tag && (!snap_blob(&c) || !snap_skip(&c, 8)))) return 0;
    }
    if (!snap_word(&c, &k)) return 0;
    while (k--) {
        if (!snap_skip(&c, 8) || !c.left) return 0;
        unsigned tag = *c.p;
        snap_skip(&c, 1);
        if (tag > 2 || !snap_skip(&c, tag == 1 ? 32 : tag == 2 ? 16 : 0)) return 0;
    }
    if (!snap_word(&c, &len) || len != c.left || len < 4 || len > SNAP_WORKSPACE_LIMIT ||
        memcmp(c.p, "VFD", 3) || c.p[3] < '1' || c.p[3] > '4') return 0;
    *workspace = len;
    return n - len < SNAP_PROCESS_LIMIT;
}
#endif

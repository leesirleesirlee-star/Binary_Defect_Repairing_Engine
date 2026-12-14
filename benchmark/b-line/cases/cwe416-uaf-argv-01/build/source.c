/* Synthetic, parameterized CWE-416 use-after-free probe (task #234).
 *
 * The binary is a prepared B-line corpus case: it has one 5-byte direct
 * CALL to free@plt inside main().  argv[1] is the controllable input:
 *
 *   valid   : no argv[1] (or anything other than "uaf") -> the program only
 *             prints a constant after the release; no use after free.
 *   invalid : argv[1] == "uaf" -> the freed victim is reused through its
 *             stale function pointer; glibc tcache leaves the first word of
 *             the freed chunk as the (NULL) next pointer, so the stale call
 *             traps with SIGSEGV.
 *
 * The frozen repair mechanism for this class is skip-nop5 (bypass_call):
 * five 0x90 bytes over the free call.  The candidate then skips the release,
 * the stale pointer still addresses live memory, the benign sink runs, and
 * both valid and invalid cases exit 0 with deterministic stdout.  The leak
 * from skipping the release is a recorded limitation.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct victim {
    void (*release_note)(void);
    char tag[24];
} victim;

static void benign_sink(void) {
    fputs("VICTIM-USED\n", stdout);
    fflush(stdout);
}

int main(int argc, char **argv) {
    victim *v = (victim *)malloc(sizeof(victim));
    if (v == NULL) {
        return 2;
    }
    v->release_note = benign_sink;
    memcpy(v->tag, "uaf-probe", 10);
    const char *mode = (argc > 1) ? argv[1] : "";
    free(v);
    if (strcmp(mode, "uaf") == 0) {
        v->release_note();
        fputs("UAF-RETURNED\n", stdout);
    } else {
        fputs("SAFE-RETURNED\n", stdout);
    }
    return 0;
}

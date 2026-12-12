/* BUILD-ONLY. Never read by analysis, AI or the auditor.
 *
 * CWE-415 double free fixture, independent C build.
 *
 * handle(argv[1]) allocates a 128-byte heap buffer, copies the argument into
 * it, prints it, releases it once through release_buffer(), and then - only
 * when the argument is 32 bytes or longer - calls free() on the same pointer
 * a second time.  glibc aborts with SIGABRT ("double free detected") on the
 * invalid path.  The valid path (0..31 bytes) frees exactly once and exits 0.
 *
 * The repair primitive is bypass_call: replace the 5-byte call to free@plt in
 * handle() with five NOPs, so the second free never happens.  The first free
 * still runs, so nothing is leaked and no freed memory is used afterwards.
 *
 * The reserved range is the zero-filled, unreferenced 1024-byte array placed
 * in .text below.  It lives inside the read-execute PT_LOAD, so a generic
 * redirect/stub primitive has a cave even though this fixture only needs
 * bypass_call.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CAPACITY_BYTES 32
#define ALLOCATION_BYTES 128
#define RESERVED_BYTES 1024

/* First release lives in its own function so that the second free in handle()
 * is the only direct free@plt call site in handle's body.  The bypass_call
 * static certificate requires exactly that shape: the release target is
 * present in the original function and absent after the site is NOPed. */
__attribute__((noinline))
static void release_buffer(char *buffer)
{
    free(buffer);
}

__attribute__((noinline))
static int handle(const char *argument)
{
    char *buffer = (char *)malloc(ALLOCATION_BYTES);
    if (buffer == NULL) {
        return 2;
    }
    strcpy(buffer, argument);
    puts(buffer);
    release_buffer(buffer);              /* first free: valid path ends here */
    if (strlen(argument) >= CAPACITY_BYTES) {
        free(buffer);                    /* CWE-415: second free, defect site */
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s <input>\n", argv[0]);
        return 2;
    }
    return handle(argv[1]);
}

/* Reserved R-X tail: 1024 zero bytes in .text, unreferenced at run time. */
__attribute__((section(".text"), used, aligned(64)))
static const unsigned char double_free_reserved[RESERVED_BYTES] = {0};

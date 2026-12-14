/* Synthetic, parameterized CWE-476 NULL-pointer-dereference probe (new corpus case).
 *
 * argv[1] is the controllable input:
 *   valid   : no argv[1] (or "safe") -> the pointer stays valid, the store
 *             succeeds and the program prints VALUE=42, exit 0.
 *   invalid : argv[1] == "null" -> the pointer is NULL and the store traps
 *             with SIGSEGV.
 *   guard   : argv[1] == "guard" -> the program's own error block runs:
 *             prints NULL-GUARDED and exits 0.  That block is the frozen
 *             error_branch target (contract message literal in main).
 *
 * The defect site is the non-RIP, register-base disp32 load of the pointer
 * slot (variable index keeps the slot at a disp32 stack offset) whose replay
 * is harmless: a guard placed there can test rax before the store executes.
 * The valid path stays byte-identical.
 */
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    int *slots[64];
    int idx = 63;
    int value = 7;
    slots[idx] = &value;
    const char *mode = (argc > 1) ? argv[1] : "";
    if (strcmp(mode, "null") == 0) {
        slots[idx] = (int *)0;
    }
    if (strcmp(mode, "guard") == 0) {
        goto error_block;
    }
    int *p = slots[idx];
    *p = 42;
    if (value == 42) {
        puts("VALUE=42");
    } else {
        puts("VALUE=7");
    }
    return 0;

error_block:
    puts("NULL-GUARDED");
    return 0;
}

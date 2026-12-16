#include "lwc.h"
#include <stdio.h>

/* Rust owns the CLI; C owns mapping, ABI translation and guest execution. */
int lwc_load(const char *path, bool inspect) {
    Pe pe = {0};
    if (!pe_read(path, &pe) || !pe_validate(&pe)) {
        pe_close(&pe); return 125;
    }
    int result = 0;
    if (inspect) {
        printf("PE32+ AMD64 | %u sections | %u image bytes | entry RVA 0x%x\n", pe.count, pe.image_size, pe.entry);
    } else result = pe_run(&pe);
    pe_close(&pe);
    return result;
}

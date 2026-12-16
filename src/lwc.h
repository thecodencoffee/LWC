#ifndef LWC_H
#define LWC_H
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

typedef struct {
    unsigned char *bytes;
    size_t length;
    uint32_t entry, image_size, headers, align, section_table;
    uint16_t count;
    uint64_t preferred;
    uint32_t dir_rva[16], dir_size[16];
} Pe;

bool pe_read(const char *path, Pe *pe);
bool pe_validate(const Pe *pe);
void pe_close(Pe *pe);
int pe_run(const Pe *pe);
uintptr_t winapi(const char *dll, const char *symbol);
#endif

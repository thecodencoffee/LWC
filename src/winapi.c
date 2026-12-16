#define _POSIX_C_SOURCE 200809L
#include "lwc.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <time.h>

#define MS __attribute__((ms_abi))
static _Thread_local uint32_t error_code;
static MS void exit_process(uint32_t code) { _exit((int)(code & 255u)); }
static MS uint32_t get_last_error(void) { return error_code; }
static MS void set_last_error(uint32_t code) { error_code = code; }
static MS intptr_t get_std_handle(uint32_t kind) {
    switch (kind) {
        case (uint32_t)-10: return 1;
        case (uint32_t)-11: return 2;
        case (uint32_t)-12: return 3;
        default: error_code = 6; return -1;
    }
}
static MS int write_file(intptr_t handle, const void *buf, uint32_t count, uint32_t *written, void *overlapped) {
    if (written) *written = 0;
    if (overlapped || handle < 2 || handle > 3) { error_code = overlapped ? 87 : 6; return 0; }
    ssize_t n;
    do { n = write((int)handle - 1, buf, count); } while (n < 0 && errno == EINTR);
    if (n < 0) { error_code = 29; return 0; }
    if (written) *written = (uint32_t)n;
    return 1;
}
static MS uint64_t tick_count(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_BOOTTIME, &t)) return 0;
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}
static MS void sleep_ms(uint32_t ms) {
    struct timespec t = { .tv_sec = ms / 1000u, .tv_nsec = (long)(ms % 1000u) * 1000000L };
    while (nanosleep(&t, &t) && errno == EINTR) {}
}
uintptr_t winapi(const char *dll, const char *symbol) {
    if (strcasecmp(dll,"kernel32.dll") && strcasecmp(dll,"kernelbase.dll")) return 0;
#define BIND(name, implementation) if (!strcmp(symbol, name)) return (uintptr_t)&implementation
    BIND("ExitProcess", exit_process);
    BIND("GetLastError", get_last_error);
    BIND("SetLastError", set_last_error);
    BIND("GetStdHandle", get_std_handle);
    BIND("WriteFile", write_file);
    BIND("GetTickCount64", tick_count);
    BIND("Sleep", sleep_ms);
#undef BIND
    return 0;
}

#include "lwc.h"
#include <stdio.h>
#include <unistd.h>
#include <sys/wait.h>
#include <errno.h>
#include <sys/resource.h>

/* Rust owns the CLI; C owns mapping, ABI translation and guest execution. */
int lwc_load(const char *path, bool inspect) {
    Pe pe = {0};
    if (!pe_read(path, &pe) || !pe_validate(&pe)) {
        pe_close(&pe); return 125;
    }
    int result = 0;
    if (inspect) {
        printf("PE32+ AMD64 | %u sections | %u image bytes | entry RVA 0x%x\n", pe.count, pe.image_size, pe.entry);
    } else {
        fflush(NULL);
        pid_t child = fork();
        if (child == 0) {
            const struct rlimit no_core = {0, 0};
            if (setrlimit(RLIMIT_CORE, &no_core)) _exit(125);
            _exit(pe_run(&pe));
        }
        if (child < 0) { perror("fork"); result = 125; }
        else {
            int status;
            pid_t waited;
            do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
            if (waited < 0) { perror("waitpid"); result = 125; }
            else if (WIFEXITED(status)) result = WEXITSTATUS(status);
            else if (WIFSIGNALED(status)) {
                fprintf(stderr, "lwc: guest terminated by signal %d\n", WTERMSIG(status));
                result = 128 + WTERMSIG(status);
            } else result = 125;
        }
    }
    pe_close(&pe);
    return result;
}

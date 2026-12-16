#define _GNU_SOURCE
#include "../src/lwc.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <stdlib.h>
#include <stdint.h>

static int run(char *const args[], const char *expected) {
    int f[2]; assert(pipe(f)==0);
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        close(f[0]); assert(dup2(f[1],1)>=0); close(f[1]);
        execv(args[0],args); _exit(126);
    }
    close(f[1]); char data[4096]; size_t used=0; ssize_t n;
    while ((n=read(f[0],data+used,sizeof data-used-1))>0) used+=(size_t)n;
    close(f[0]); data[used]=0;
    int status; assert(waitpid(pid,&status,0)==pid); assert(WIFEXITED(status));
    if (expected) assert(strstr(data,expected));
    return WEXITSTATUS(status);
}
static void write_fixture(const char *path,const Pe *p,size_t size) {
    FILE *f=fopen(path,"wb"); assert(f); assert(fwrite(p->bytes,1,size,f)==size); assert(!fclose(f));
}
static void rejected(const char *path) {
    char *const args[]={"./build/lwc","run",(char *)path,NULL};
    assert(run(args,NULL)==125);
}
static void relocated(const Pe *p) {
    int f[2]; assert(!pipe(f)); pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        close(f[0]); assert(dup2(f[1],1)>=0); close(f[1]);
        void *occupied=mmap((void *)(uintptr_t)p->preferred,p->image_size,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
        assert(occupied!=MAP_FAILED); _exit(pe_run(p));
    }
    close(f[1]); char s[64]={0}; ssize_t n=read(f[0],s,sizeof s-1); assert(n==12);
    close(f[0]); int status; assert(waitpid(pid,&status,0)==pid); assert(WIFEXITED(status)&&WEXITSTATUS(status)==42); assert(!strcmp(s,"Hello, LWC!\n"));
}
static void api_test(void) {
#define ABI __attribute__((ms_abi))
    typedef uint32_t(ABI *GetError)(void);
    typedef void(ABI *SetError)(uint32_t);
    typedef intptr_t(ABI *GetHandle)(uint32_t);
    typedef int(ABI *Write)(intptr_t,const void*,uint32_t,uint32_t*,void*);
    typedef uint64_t(ABI *Tick)(void);
    typedef void(ABI *Sleep)(uint32_t);
    GetError get=(GetError)winapi("KERNEL32.dll","GetLastError");
    SetError set=(SetError)winapi("kernelbase.dll","SetLastError");
    GetHandle handle=(GetHandle)winapi("kernel32.dll","GetStdHandle");
    Write write_fn=(Write)winapi("kernel32.dll","WriteFile");
    Tick tick=(Tick)winapi("kernel32.dll","GetTickCount64");
    Sleep sleep_fn=(Sleep)winapi("kernel32.dll","Sleep");
    assert(get&&set&&handle&&write_fn&&tick&&sleep_fn);
    set(123); assert(get()==123);
    assert(handle((uint32_t)-10)==1&&handle((uint32_t)-11)==2&&handle((uint32_t)-12)==3);
    assert(handle(0)==-1&&get()==6);
    uint32_t wrote=77; assert(!write_fn(-1,"",0,&wrote,NULL)&&wrote==0&&get()==6);
    assert(!write_fn(2,"",0,&wrote,(void *)1)&&get()==87);
    uint64_t before=tick(); sleep_fn(20); assert(tick()>=before+15);
    assert(!winapi("unknown.dll","ExitProcess")&&!winapi("kernel32.dll","Unknown"));
}
int main(void) {
    assert(run((char *const[]){"./build/lwc","--version",NULL},"lwc 0.1.0")==0);
    assert(run((char *const[]){"./build/lwc","inspect","build/fixture.exe",NULL},"PE32+ AMD64")==0);
    assert(run((char *const[]){"./build/lwc","run","build/fixture.exe",NULL},"Hello, LWC!\n")==42);
    Pe p={0}; assert(pe_read("build/fixture.exe",&p)&&pe_validate(&p));
    relocated(&p);
    /* A deliberately invalid instruction must terminate only the guest. */
    unsigned char saved[2];
    uint32_t raw_offset;
    memcpy(&raw_offset,p.bytes+p.section_table+20,4);
    memcpy(saved,p.bytes+raw_offset,2);
    p.bytes[raw_offset]=0x0f; p.bytes[raw_offset+1]=0x0b;
    write_fixture("build/crash.exe",&p,p.length);
    assert(run((char *const[]){"./build/lwc","run","build/crash.exe",NULL},NULL)==132);
    memcpy(p.bytes+raw_offset,saved,2);

    write_fixture("build/truncated.exe",&p,64); rejected("build/truncated.exe");
    unsigned char original=p.bytes[0]; p.bytes[0]=0;
    write_fixture("build/bad.exe",&p,p.length); rejected("build/bad.exe"); p.bytes[0]=original;
    uint32_t nt; memcpy(&nt,p.bytes+0x3c,4); unsigned char machine[2]; memcpy(machine,p.bytes+nt+4,2);
    p.bytes[nt+4]=0x4c; p.bytes[nt+5]=0x01; write_fixture("build/x86.exe",&p,p.length); rejected("build/x86.exe"); memcpy(p.bytes+nt+4,machine,2);
    uint32_t invalid=0xffffff00; unsigned char original_rva[4]; memcpy(original_rva,p.bytes+p.section_table+12,4);
    memcpy(p.bytes+p.section_table+12,&invalid,4); write_fixture("build/section.exe",&p,p.length); rejected("build/section.exe"); memcpy(p.bytes+p.section_table+12,original_rva,4);
    size_t i; for(i=0;i+12<p.length;i++) if(!memcmp(p.bytes+i,"GetStdHandle",12)) break;
    assert(i+12<p.length); p.bytes[i]='X'; write_fixture("build/unsupported.exe",&p,p.length); rejected("build/unsupported.exe");
    pe_close(&p);
    api_test();
    char home[]="build/test-data-XXXXXX"; assert(mkdtemp(home));
    char absolute[4096]; assert(realpath(home,absolute)); assert(!setenv("XDG_DATA_HOME",absolute,1));
    assert(run((char *const[]){"./build/lwc","install","hello","build/bad.exe",NULL},NULL)==125);
    assert(run((char *const[]){"./build/lwc","install","hello","build/fixture.exe",NULL},"Installed hello")==0);
    assert(run((char *const[]){"./build/lwc","launch","hello",NULL},"Hello, LWC!")==42);
    assert(run((char *const[]){"./build/lwc","install","hello","build/fixture.exe",NULL},NULL)==125);
    assert(run((char *const[]){"./build/lwc","install","../escape","build/fixture.exe",NULL},NULL)==125);
    assert(run((char *const[]){"./build/lwc","uninstall","hello",NULL},"Uninstalled hello")==0);
    assert(run((char *const[]){"./build/lwc","launch","hello",NULL},NULL)==125);
    puts("All LWC tests passed (execution, relocation, WinAPI, malformed inputs, unsupported imports, portable install lifecycle).");
}

#define _GNU_SOURCE
#include "lwc.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <limits.h>

#define MAX_IMAGE (256u * 1024u * 1024u)
#define PAGE 4096u
static uint16_t u16(const unsigned char *p) { uint16_t x; memcpy(&x,p,2); return x; }
static uint32_t u32(const unsigned char *p) { uint32_t x; memcpy(&x,p,4); return x; }
static uint64_t u64(const unsigned char *p) { uint64_t x; memcpy(&x,p,8); return x; }
static void put64(unsigned char *p, uint64_t x) { memcpy(p,&x,8); }
static bool fits(size_t size, uint64_t offset, uint64_t n) { return offset <= size && n <= size - offset; }
static bool fail(const char *why) { fprintf(stderr,"lwc: %s\n",why); return false; }
void pe_close(Pe *p) { free(p->bytes); memset(p,0,sizeof *p); }
bool pe_read(const char *path, Pe *p) {
    int fd = open(path,O_RDONLY|O_CLOEXEC|O_NONBLOCK);
    if (fd < 0) { perror(path); return false; }
    struct stat st;
    if (fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_size < 64 || st.st_size > MAX_IMAGE) {
        close(fd); return fail("invalid executable file size or type");
    }
    p->length = (size_t)st.st_size;
    p->bytes = malloc(p->length);
    if (!p->bytes) { close(fd); return fail("allocation failed"); }
    size_t pos = 0;
    while (pos < p->length) {
        ssize_t n = read(fd,p->bytes+pos,p->length-pos);
        if (n <= 0) { close(fd); return fail("could not read executable"); }
        pos += (size_t)n;
    }
    close(fd);
    const unsigned char *b=p->bytes;
    if (u16(b)!=0x5a4d) return fail("missing MZ header");
    uint32_t nt = u32(b+0x3c);
    if (!fits(p->length,nt,24) || u32(b+nt)!=0x4550) return fail("invalid PE signature");
    const unsigned char *coff=b+nt+4;
    if (u16(coff)!=0x8664) return fail("only AMD64 executables supported");
    p->count=u16(coff+2);
    uint16_t opt_size=u16(coff+16), flags=u16(coff+18);
    if (!(flags&2) || (flags&0x2000) || !p->count || p->count>96) return fail("unsupported PE image type");
    uint64_t opt=(uint64_t)nt+24;
    if (!fits(p->length,opt,opt_size) || opt_size<112 || u16(b+opt)!=0x20b) return fail("invalid PE32+ header");
    const unsigned char *o=b+opt;
    p->entry=u32(o+16); p->preferred=u64(o+24); p->align=u32(o+32);
    p->image_size=u32(o+56); p->headers=u32(o+60);
    uint32_t dirs=u32(o+108);
    if (dirs>16 || (uint32_t)opt_size<112+dirs*8) return fail("invalid data directories");
    for (uint32_t i=0;i<dirs;i++) { p->dir_rva[i]=u32(o+112+8*i); p->dir_size[i]=u32(o+116+8*i); }
    if (!fits(p->length,opt+opt_size,(uint64_t)p->count*40)) return fail("truncated section table");
    p->section_table=(uint32_t)(opt+opt_size);
    return true;
}
static const unsigned char *section(const Pe *p,unsigned i) { return p->bytes+p->section_table+40*i; }
static uint32_t extent(const unsigned char *s) { uint32_t a=u32(s+8), b=u32(s+16); return a>b?a:b; }
static uint64_t rounded(uint32_t n) { return ((uint64_t)n+PAGE-1)&~((uint64_t)PAGE-1); }
bool pe_validate(const Pe *p) {
    if (!p->image_size || p->image_size>MAX_IMAGE || p->image_size%PAGE || p->align<PAGE || (p->align&(p->align-1)) || !p->headers || p->headers>p->image_size || p->headers>p->length || !fits(p->headers,p->section_table,(uint64_t)p->count*40)) return fail("invalid image layout");
    if (p->dir_rva[9] || p->dir_rva[13] || p->dir_rva[14]) return fail("TLS, delay imports and managed images are unsupported");
    bool entry=false;
    for (unsigned i=0;i<p->count;i++) {
        const unsigned char *s=section(p,i);
        uint32_t addr=u32(s+12), n=extent(s), raw=u32(s+16), off=u32(s+20), flags=u32(s+36);
        if (!n) continue;
        if (addr%PAGE || addr<rounded(p->headers) || !fits(p->image_size,addr,rounded(n)) || (raw && !fits(p->length,off,raw))) return fail("invalid section bounds");
        if ((flags&0xa0000000u)==0xa0000000u) return fail("writable executable sections unsupported");
        if ((flags&0x20000000u) && p->entry>=addr && (uint64_t)p->entry<addr+n) entry=true;
        for (unsigned j=0;j<i;j++) {
            const unsigned char *t=section(p,j);
            uint32_t a=u32(t+12), m=extent(t);
            if (m && (uint64_t)addr < a+rounded(m) && (uint64_t)a < addr+rounded(n)) return fail("overlapping sections");
        }
    }
    if (!entry) return fail("entry point outside executable section");
    for (unsigned i=0;i<16;i++) {
        if (i==4) continue; /* certificate table is a file offset */
        if ((p->dir_rva[i]||p->dir_size[i]) && (!p->dir_rva[i]||!p->dir_size[i]||!fits(p->image_size,p->dir_rva[i],p->dir_size[i]))) return fail("invalid directory bounds");
    }
    return true;
}
static bool relocate(const Pe *p,unsigned char *m) {
    uint64_t delta=(uint64_t)(uintptr_t)m-p->preferred;
    if (!delta) return true;
    uint32_t r=p->dir_rva[5], n=p->dir_size[5];
    if (!r || n<8) return fail("preferred base unavailable and no relocations");
    uint32_t pos=0;
    while (pos<n) {
        if (n-pos<8) return fail("truncated relocation block");
        uint32_t page=u32(m+r+pos), block=u32(m+r+pos+4);
        if (block<8 || block>n-pos || block%2) return fail("invalid relocation block");
        for (uint32_t i=8;i<block;i+=2) {
            uint16_t x=u16(m+r+pos+i); unsigned type=x>>12;
            if (!type) continue;
            uint64_t target=(uint64_t)page+(x&4095);
            if (type!=10 || !fits(p->image_size,target,8)) return fail("unsupported or invalid relocation");
            put64(m+target,u64(m+target)+delta);
        }
        pos+=block;
    }
    return true;
}
static const char *name_at(const Pe *p,unsigned char *m,uint64_t addr) {
    if (!fits(p->image_size,addr,1)) return NULL;
    size_t max=p->image_size-(size_t)addr; if(max>512) max=512;
    return memchr(m+addr,0,max)?(const char *)m+addr:NULL;
}
static bool imports(const Pe *p,unsigned char *m) {
    uint32_t r=p->dir_rva[1], n=p->dir_size[1];
    if (!r) return true;
    for (uint32_t off=0;off+20<=n;off+=20) {
        unsigned char *d=m+r+off;
        uint32_t lookup=u32(d), name=u32(d+12), iat=u32(d+16);
        if (!lookup&&!name&&!iat&&!u32(d+4)&&!u32(d+8)) return true;
        const char *dll=name_at(p,m,name);
        if (!name||!dll||!iat) return fail("invalid import descriptor");
        if (!lookup) lookup=iat;
        for (uint64_t k=0;;k+=8) {
            uint64_t src=(uint64_t)lookup+k,dst=(uint64_t)iat+k;
            if (!fits(p->image_size,src,8)||!fits(p->image_size,dst,8)) return fail("unterminated import table");
            uint64_t v=u64(m+src); if (!v) break;
            if (v>>63 || v>UINT32_MAX || v>UINT32_MAX-2) return fail("ordinal or invalid import");
            const char *sym=name_at(p,m,v+2);
            if (!sym) return fail("invalid import name");
            uintptr_t fn=winapi(dll,sym);
            if (!fn) { fprintf(stderr,"lwc: unsupported import %s!%s\n",dll,sym); return false; }
            put64(m+dst,(uint64_t)fn);
        }
    }
    return fail("unterminated import directory");
}
int pe_run(const Pe *p) {
    unsigned char *m=MAP_FAILED;
    if (p->preferred>=65536 && p->preferred%PAGE==0 && p->preferred<=UINTPTR_MAX-p->image_size)
        m=mmap((void *)(uintptr_t)p->preferred,p->image_size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
    if (m==MAP_FAILED) m=mmap(NULL,p->image_size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if (m==MAP_FAILED) { perror("mmap"); return 125; }
    memcpy(m,p->bytes,p->headers);
    for (unsigned i=0;i<p->count;i++) {
        const unsigned char *s=section(p,i);
        if (u32(s+16)) memcpy(m+u32(s+12),p->bytes+u32(s+20),u32(s+16));
    }
    int status=125;
    if (!relocate(p,m)||!imports(p,m)) goto done;
    if (mprotect(m,p->image_size,PROT_NONE) || mprotect(m,rounded(p->headers),PROT_READ)) { perror("mprotect"); goto done; }
    for (unsigned i=0;i<p->count;i++) {
        const unsigned char *s=section(p,i); uint32_t n=extent(s), f=u32(s+36);
        if (!n) continue;
        int prot=((f&0x40000000u)?PROT_READ:0)|((f&0x80000000u)?PROT_WRITE:0)|((f&0x20000000u)?PROT_EXEC:0);
        if (mprotect(m+u32(s+12),rounded(n),prot)) { perror("mprotect"); goto done; }
    }
    typedef int (__attribute__((ms_abi)) *Entry)(void);
    Entry entry=(Entry)(m+p->entry);
    status=entry()&255;
done:
    munmap(m,p->image_size);
    return status;
}

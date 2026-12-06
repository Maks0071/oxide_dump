#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <sys/mman.h>
#include <errno.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <execinfo.h>

extern void sys_icache_invalidate(void *start, size_t len);

typedef struct {
    uintptr_t target_off;
    void *hook_fn;
    void **orig_ptr;
    const char *tag;
} hook_entry_t;

// Оригінальні точки входу (trampolines)
static void (*orig_418968)(void *p1) = NULL;
static void (*orig_4159f4)(void *p1, long p2, uint64_t p3, void *p4) = NULL;
static void (*orig_416f34)(uint32_t p1, uint64_t p2, long p3, uint64_t p4, uint64_t p5) = NULL;
static void (*orig_41878c)(void *p1, void *p2, uint32_t p3, uint64_t p4, void *p5) = NULL;

static void log_bt(const char *label) {
    void *frames[12];
    int n = backtrace(frames, 12);
    NSLog(@"[BT %s] frames=%d", label, n);
    for (int i = 0; i < n; i++) {
        Dl_info info;
        if (dladdr(frames[i], &info) && info.dli_fname) {
            const char *slash = strrchr(info.dli_fname, '/');
            const char *name = slash ? slash + 1 : info.dli_fname;
            uintptr_t off = (uintptr_t)frames[i] - (uintptr_t)info.dli_fbase;
            NSLog(@"  #%02d %p (%s + 0x%lx)", i, frames[i], name, (unsigned long)off);
        } else {
            NSLog(@"  #%02d %p", i, frames[i]);
        }
    }
}

// 1. Лог входу в FUN_00418968 (без mprotect/патчу цієї адреси)
static void hooked_418968(void *p1) {
    NSLog(@"[CALL 0x418968] p1=%p", p1);
    if (orig_418968) {
        orig_418968(p1);
    }
}

// 2. Лог входу в FUN_004159f4
static void hooked_4159f4(void *p1, long p2, uint64_t p3, void *p4) {
    const char *s1 = (p1 && (uintptr_t)p1 > 0x10000) ? "<ptr>" : "null";
    NSLog(@"[CALL 0x4159f4] p1=%p(%s) p2=0x%lx p3=0x%llx p4=%p",
          p1, s1, p2, (unsigned long long)p3, p4);
    log_bt("0x4159f4");
    if (orig_4159f4) {
        orig_4159f4(p1, p2, p3, p4);
    }
}

// 3. Лог входу в FUN_00416f34 (диспетчер алерту та 6s таймера)
static void hooked_416f34(uint32_t p1, uint64_t p2, long p3, uint64_t p4, uint64_t p5) {
    NSLog(@"[CALL 0x416f34] p1=0x%x p2=0x%llx p3=0x%lx p4=0x%llx p5=0x%llx",
          p1, (unsigned long long)p2, p3, (unsigned long long)p4, (unsigned long long)p5);
    log_bt("0x416f34");
    if (orig_416f34) {
        orig_416f34(p1, p2, p3, p4, p5);
    }
}

// 4. Хук на 0x41878c (збережено з робочої конфігурації)
static void hooked_41878c(void *p1, void *p2, uint32_t p3, uint64_t p4, void *p5) {
    NSLog(@"[CALL 0x41878c] p1=%p p2=%p p3=0x%x p4=0x%llx p5=%p",
          p1, p2, p3, (unsigned long long)p4, p5);
    if (orig_41878c) {
        orig_41878c(p1, p2, p3, p4, p5);
    }
}

// Будуємо трамплін (16 байт: оригінальні 1 інструкція/8 байт + стрибок назад)
// Для простоти і стабільності на arm64 копіюємо перші 2 інструкції (8 байт) + ldr x16, #8; br x16; .8byte ret_addr
static void *make_trampoline(uint8_t *target) {
    size_t page_size = (size_t)sysconf(_SC_PAGESIZE);
    uint8_t *tramp = mmap(NULL, page_size, PROT_READ | PROT_WRITE | PROT_EXEC,
                          MAP_ANON | MAP_PRIVATE, -1, 0);
    if (tramp == MAP_FAILED) {
        return NULL;
    }
    // Копіюємо 2 інструкції ARM64 (8 байт)
    memcpy(tramp, target, 8);

    // Стрибок на target + 8:
    // ldr x16, #8   -> 0x58000050
    // br  x16       -> 0xd61f0200
    // .quad target+8
    uint32_t *ins = (uint32_t *)(tramp + 8);
    ins[0] = 0x58000050;
    ins[1] = 0xd61f0200;
    *(uint64_t *)(tramp + 16) = (uint64_t)(target + 8);

    sys_icache_invalidate(tramp, 24);
    return tramp;
}

static bool install_arm64_hook(uintptr_t addr, void *replacement, void **orig_out, const char *tag) {
    size_t page_size = (size_t)sysconf(_SC_PAGESIZE);
    uintptr_t page_start = addr & ~(page_size - 1);

    void *tramp = make_trampoline((uint8_t *)addr);
    if (!tramp) {
        NSLog(@"[%s] mmap trampoline failed addr=0x%lx errno=%d (%s)",
              tag, (unsigned long)addr, errno, strerror(errno));
        return false;
    }
    *orig_out = tramp;

    int prot_res = mprotect((void *)page_start, page_size, PROT_READ | PROT_WRITE | PROT_EXEC);
    if (prot_res != 0) {
        NSLog(@"[%s] ok=0 errno=%d (%s) addr=0x%lx",
              tag, errno, strerror(errno), (unsigned long)addr);
        return false;
    }

    // Записуємо в target:
    // ldr x16, #8  -> 0x58000050
    // br  x16      -> 0xd61f0200
    // .quad replacement
    uint32_t *patch_ins = (uint32_t *)addr;
    patch_ins[0] = 0x58000050;
    patch_ins[1] = 0xd61f0200;
    *(uint64_t *)(addr + 8) = (uint64_t)replacement;

    sys_icache_invalidate((void *)page_start, page_size);
    mprotect((void *)page_start, page_size, PROT_READ | PROT_EXEC);

    NSLog(@"[%s] ok=1 errno=0 addr=0x%lx", tag, (unsigned long)addr);
    return true;
}

static void handle_libloader_image(const struct mach_header *mh, intptr_t slide) {
    Dl_info info;
    if (!dladdr(mh, &info) || !info.dli_fname) return;
    if (!strstr(info.dli_fname, "libloader.framework/libloader")) return;

    static uintptr_t last_base = 0;
    if ((uintptr_t)mh == last_base) return;
    last_base = (uintptr_t)mh;

    NSLog(@"[LOADER] img=%s base=%p slide=0x%lx", info.dli_fname, mh, (long)slide);

    uintptr_t base = (uintptr_t)mh;

    // 0x418968 — лише логуємо вхід, mprotect/патч НЕ робимо
    orig_418968 = (void (*)(void *))(base + 0x418968);
    NSLog(@"[HOOK_0x418968] log-only armed (no mprotect) addr=0x%lx", (unsigned long)(base + 0x418968));

    // Ставимо хуки з логуванням на 0x4159f4, 0x416f34 та 0x41878c
    install_arm64_hook(base + 0x4159f4, (void *)hooked_4159f4, (void **)&orig_4159f4, "HOOK_0x4159f4");
    install_arm64_hook(base + 0x416f34, (void *)hooked_416f34, (void **)&orig_416f34, "HOOK_0x416f34");
    install_arm64_hook(base + 0x41878c, (void *)hooked_41878c, (void **)&orig_41878c, "HOOK_0x41878c");
}

static void on_dyld_image_added(const struct mach_header *mh, intptr_t slide) {
    handle_libloader_image(mh, slide);
}

__attribute__((constructor))
static void init_bypass_logger(void) {
    NSLog(@"[CTOR] libloader bypass armed");

    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const struct mach_header *mh = _dyld_get_image_header(i);
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        if (mh) {
            handle_libloader_image(mh, slide);
        }
    }

    _dyld_register_func_for_add_image(on_dyld_image_added);
}

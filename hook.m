#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <libkern/OSCacheControl.h>
#import <sys/mman.h>
#import <dlfcn.h>
#import <execinfo.h>
#import <signal.h>
#import <pthread.h>
#include <errno.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const uintptr_t kOff_Loader_Block_0x41878c = 0x41878c;

static FILE *g_logFile = NULL;
static pthread_mutex_t g_logMutex = PTHREAD_MUTEX_INITIALIZER;
static uintptr_t g_loaderBase  = 0;
static intptr_t  g_loaderSlide = 0;
static uintptr_t g_loaderEnd   = 0;
static uintptr_t g_unityBase   = 0;
static uintptr_t g_unityEnd    = 0;
static bool      g_loaderHooked = false;
static uint64_t  g_blockedHits  = 0;

static void openDumpFileIfNeeded(void) {
    if (g_logFile) return;
    NSArray<NSString *> *paths = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docDir = [paths firstObject];
    if (!docDir) return;
    NSString *fullPath = [docDir stringByAppendingPathComponent:@"il2cpp_dump.txt"];
    g_logFile = fopen([fullPath UTF8String], "a");
}

static void refreshModuleBoundsLocked(void) {
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; ++i) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        uintptr_t hdrAddr = (uintptr_t)_dyld_get_image_header(i);
        if (strstr(name, "libloader") != NULL && g_loaderBase == 0) {
            g_loaderBase  = hdrAddr;
            g_loaderSlide = _dyld_get_image_vmaddr_slide(i);
            g_loaderEnd   = hdrAddr + 0x08000000ULL;
        } else if (strstr(name, "UnityFramework") != NULL && g_unityBase == 0) {
            g_unityBase = hdrAddr;
            g_unityEnd  = hdrAddr + 0x08000000ULL;
        }
    }
}

static void logRawLocked(const char *fmt, ...) {
    openDumpFileIfNeeded();
    if (!g_logFile) return;
    va_list args;
    va_start(args, fmt);
    vfprintf(g_logFile, fmt, args);
    va_end(args);
    fflush(g_logFile);
}

static void dumpBacktraceLocked(const char *tag) {
    openDumpFileIfNeeded();
    refreshModuleBoundsLocked();
    if (!g_logFile) return;

    void *frames[64];
    int n = backtrace(frames, 64);

    fprintf(g_logFile, "=== EVENT: %s (frames=%d, loaderBase=0x%llx, unityBase=0x%llx) ===\n",
            tag ? tag : "unknown", n,
            (unsigned long long)g_loaderBase,
            (unsigned long long)g_unityBase);

    for (int i = 0; i < n; ++i) {
        uintptr_t addr = (uintptr_t)frames[i];
        Dl_info info;
        memset(&info, 0, sizeof(info));
        dladdr(frames[i], &info);

        const char *fname = info.dli_fname ? strrchr(info.dli_fname, '/') : NULL;
        fname = fname ? (fname + 1) : (info.dli_fname ? info.dli_fname : "?");
        const char *sname = info.dli_sname ? info.dli_sname : "sub";
        uintptr_t modBase = (uintptr_t)info.dli_fbase;
        uintptr_t off = (modBase != 0 && addr >= modBase) ? (addr - modBase) : 0;

        fprintf(g_logFile, "  #%02d [%s] off=0x%llx (abs=0x%llx) %s\n",
                i, fname, (unsigned long long)off, (unsigned long long)addr, sname);
    }
    fprintf(g_logFile, "\n");
    fflush(g_logFile);
}

static void logEventWithStack(const char *tag, const char *fmt, ...) {
    pthread_mutex_lock(&g_logMutex);
    openDumpFileIfNeeded();
    if (g_logFile) {
        va_list args;
        va_start(args, fmt);
        vfprintf(g_logFile, fmt, args);
        va_end(args);
        fputc('\n', g_logFile);
    }
    dumpBacktraceLocked(tag);
    pthread_mutex_unlock(&g_logMutex);
}

// Заміна FUN_0041878c (0x41878c у libloader): одразу повертаємо void, не викликаючи оригінал
static void hooked_FUN_0041878c(void *a0, void *a1, void *a2, void *a3) {
    (void)a0; (void)a1; (void)a2; (void)a3;
    pthread_mutex_lock(&g_logMutex);
    g_blockedHits++;
    uint64_t hit = g_blockedHits;
    if (hit <= 10) {
        logRawLocked("[BLOCK_0x41878c] hit=%llu -> skipped original (FUN_00416f34 suppressed)\n",
                     (unsigned long long)hit);
    }
    pthread_mutex_unlock(&g_logMutex);
    return;
}

static bool installArm64DirectRedirect(uintptr_t targetAddr, void *replacement, int *outErr) {
    if (outErr) *outErr = 0;
    if (!targetAddr || !replacement) return false;

    const size_t patchSize = 16;
    uintptr_t pageStart = targetAddr & ~(uintptr_t)0x3FFF;
    size_t pageLen = (((targetAddr + patchSize) - pageStart) + 0x3FFF) & ~(size_t)0x3FFF;

    if (mprotect((void *)pageStart, pageLen, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        if (outErr) *outErr = errno;
        return false;
    }

    // LDR X16, #8; BR X16; .quad replacement
    uint32_t *patchWords = (uint32_t *)targetAddr;
    patchWords[0] = 0x58000050;
    patchWords[1] = 0xD61F0200;
    *(uintptr_t *)(patchWords + 2) = (uintptr_t)replacement;

    mprotect((void *)pageStart, pageLen, PROT_READ | PROT_EXEC);
    sys_icache_invalidate((void *)pageStart, pageLen);
    return true;
}

static void tryHookLoader(const struct mach_header *mh, intptr_t slide, const char *imgName) {
    if (!imgName || strstr(imgName, "libloader") == NULL) return;

    Dl_info dlInfo;
    memset(&dlInfo, 0, sizeof(dlInfo));
    dladdr((const void *)mh, &dlInfo);

    pthread_mutex_lock(&g_logMutex);
    openDumpFileIfNeeded();

    if (g_loaderHooked) {
        pthread_mutex_unlock(&g_logMutex);
        return;
    }

    g_loaderBase  = (uintptr_t)mh;
    g_loaderSlide = slide;
    g_loaderEnd   = g_loaderBase + 0x08000000ULL;

    uintptr_t targetFromBase  = g_loaderBase + kOff_Loader_Block_0x41878c;
    uintptr_t targetFromSlide = (uintptr_t)g_loaderSlide + kOff_Loader_Block_0x41878c;
    const uint32_t *ins = (const uint32_t *)targetFromBase;

    logRawLocked("[LOADER_FOUND] img=%s mh=0x%llx slide=0x%llx dli_fbase=0x%llx\n"
                 "[LOADER_TARGET] off=0x41878c fromBase=0x%llx fromSlide=0x%llx bytes=0x%08x/0x%08x\n",
                 imgName,
                 (unsigned long long)g_loaderBase,
                 (unsigned long long)g_loaderSlide,
                 (unsigned long long)(uintptr_t)dlInfo.dli_fbase,
                 (unsigned long long)targetFromBase,
                 (unsigned long long)targetFromSlide,
                 ins[0], ins[1]);

    int hookErr = 0;
    bool ok = installArm64DirectRedirect(targetFromBase, (void *)&hooked_FUN_0041878c, &hookErr);
    g_loaderHooked = ok;

    logRawLocked("[LOADER_HOOK_0x41878c] ok=%d errno=%d (%s)\n",
                 ok ? 1 : 0, hookErr, strerror(hookErr));
    pthread_mutex_unlock(&g_logMutex);
}

static void onDyldImageAdded(const struct mach_header *mh, intptr_t slide) {
    const char *imgName = NULL;
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; ++i) {
        if (_dyld_get_image_header(i) == mh) {
            imgName = _dyld_get_image_name(i);
            break;
        }
    }

    pthread_mutex_lock(&g_logMutex);
    refreshModuleBoundsLocked();
    pthread_mutex_unlock(&g_logMutex);

    tryHookLoader(mh, slide, imgName);
}

// Контроль алертів та закриття процесу (щоб зловити 0x418968 / 0x418bb8 або інші XREF)
static id (*orig_alertControllerWithTitle)(id, SEL, NSString *, NSString *, NSInteger) = NULL;
static id hook_alertControllerWithTitle(id self, SEL _cmd, NSString *title, NSString *message, NSInteger style) {
    logEventWithStack("ALERT", "[UIAlertController] title='%s' | message='%s' | style=%ld",
                      title ? [title UTF8String] : "",
                      message ? [message UTF8String] : "",
                      (long)style);
    return orig_alertControllerWithTitle(self, _cmd, title, message, style);
}

static void swizzleClassMethod(Class cls, SEL sel, IMP newImp, IMP *origImp) {
    if (!cls || !sel) return;
    Method m = class_getClassMethod(cls, sel);
    if (!m) return;
    *origImp = method_setImplementation(m, newImp);
}

static void onSignalCaught(int sig, siginfo_t *info, void *uap) {
    (void)uap;
    uintptr_t faultAddr = info ? (uintptr_t)info->si_addr : 0;
    logEventWithStack("SIGNAL", "[SIGNAL] sig=%d code=%d faultAddr=0x%llx",
                      sig, info ? info->si_code : 0, (unsigned long long)faultAddr);
    signal(sig, SIG_DFL);
    raise(sig);
}

static void installSignalHandlers(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = onSignalCaught;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);

    int sigs[] = { SIGABRT, SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGSYS };
    for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); ++i) {
        sigaction(sigs[i], &sa, NULL);
    }
}

__attribute__((used)) void custom_exit(int status) {
    logEventWithStack("EXIT", "[EXIT] exit(%d) called!", status);
    exit(status);
}

__attribute__((used)) void custom__exit(int status) {
    logEventWithStack("_EXIT", "[_EXIT] _exit(%d) called!", status);
    _exit(status);
}

__attribute__((used)) void custom_abort(void) {
    logEventWithStack("ABORT", "[ABORT] abort() called!");
    abort();
}

__attribute__((used)) int custom_raise(int sig) {
    logEventWithStack("RAISE", "[RAISE] raise(%d) called!", sig);
    return raise(sig);
}

struct interpose_s {
    void *new_func;
    void *orig_func;
};

__attribute__((used, section("__DATA,__interpose")))
static struct interpose_s interposers[] = {
    { (void *)custom_exit,  (void *)exit },
    { (void *)custom__exit, (void *)_exit },
    { (void *)custom_abort, (void *)abort },
    { (void *)custom_raise, (void *)raise },
};

__attribute__((constructor))
static void initLoaderBypass(void) {
    installSignalHandlers();

    pthread_mutex_lock(&g_logMutex);
    refreshModuleBoundsLocked();
    logRawLocked("[CTOR_BYPASS] hooked exit/abort/raise + signals + dyld listener\n");
    pthread_mutex_unlock(&g_logMutex);

    Class alertCls = objc_getClass("UIAlertController");
    swizzleClassMethod(alertCls,
                       @selector(alertControllerWithTitle:message:preferredStyle:),
                       (IMP)hook_alertControllerWithTitle,
                       (IMP *)&orig_alertControllerWithTitle);

    _dyld_register_func_for_add_image(&onDyldImageAdded);
}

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

static const uintptr_t kOff_Loader_Primary_0x41878c   = 0x41878c;
static const uintptr_t kOff_Loader_Secondary_0x418968 = 0x418968;

static pthread_mutex_t g_logMutex = PTHREAD_MUTEX_INITIALIZER;
static uintptr_t g_loaderBase  = 0;
static intptr_t  g_loaderSlide = 0;
static bool      g_loaderHooked = false;
static uint64_t  g_hit0x41878c  = 0;
static uint64_t  g_hit0x418968  = 0;

static NSString *getDumpPath(void) {
    NSArray<NSString *> *paths = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docDir = [paths firstObject];
    if (!docDir) return nil;
    return [docDir stringByAppendingPathComponent:@"il2cpp_dump.txt"];
}

static void appendLogLocked(const char *text) {
    if (!text) return;
    NSString *path = getDumpPath();
    if (!path) return;
    FILE *f = fopen([path UTF8String], "a");
    if (!f) return;
    fputs(text, f);
    fflush(f);
    int fd = fileno(f);
    if (fd >= 0) fsync(fd);
    fclose(f);
}

static void logFmt(const char *fmt, ...) {
    char buf[1024];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    pthread_mutex_lock(&g_logMutex);
    appendLogLocked(buf);
    pthread_mutex_unlock(&g_logMutex);
}

static void logStackEvent(const char *tag, const char *detail) {
    void *frames[32];
    int n = backtrace(frames, 32);

    pthread_mutex_lock(&g_logMutex);
    NSString *path = getDumpPath();
    if (path) {
        FILE *f = fopen([path UTF8String], "a");
        if (f) {
            fprintf(f, "=== EVENT: %s (%s) frames=%d ===\n",
                    tag ? tag : "?", detail ? detail : "", n);
            for (int i = 0; i < n; ++i) {
                Dl_info info;
                memset(&info, 0, sizeof(info));
                dladdr(frames[i], &info);

                const char *fname = info.dli_fname ? strrchr(info.dli_fname, '/') : NULL;
                fname = fname ? (fname + 1) : (info.dli_fname ? info.dli_fname : "?");
                const char *sname = info.dli_sname ? info.dli_sname : "sub";
                uintptr_t addr = (uintptr_t)frames[i];
                uintptr_t base = (uintptr_t)info.dli_fbase;
                uintptr_t off  = (base != 0 && addr >= base) ? (addr - base) : 0;

                fprintf(f, "  #%02d [%s] off=0x%llx (abs=0x%llx) %s\n",
                        i, fname, (unsigned long long)off, (unsigned long long)addr, sname);
            }
            fputc('\n', f);
            fflush(f);
            int fd = fileno(f);
            if (fd >= 0) fsync(fd);
            fclose(f);
        }
    }
    pthread_mutex_unlock(&g_logMutex);
}

// 1) Основний хук: 0x41878c -> миттєвий return (void) без виклику оригіналу
static void hooked_0x41878c(void *a0, void *a1, void *a2, void *a3) {
    (void)a0; (void)a1; (void)a2; (void)a3;
    pthread_mutex_lock(&g_logMutex);
    g_hit0x41878c++;
    uint64_t h = g_hit0x41878c;
    if (h <= 10) {
        char line[160];
        snprintf(line, sizeof(line), "[HIT_0x41878c] count=%llu -> return void\n", (unsigned long long)h);
        appendLogLocked(line);
    }
    pthread_mutex_unlock(&g_logMutex);
    return;
}

// 2) Резервний хук: 0x418968 -> теж відсікаємо без виклику оригіналу
static void hooked_0x418968(void *a0, void *a1, void *a2, void *a3) {
    (void)a0; (void)a1; (void)a2; (void)a3;
    pthread_mutex_lock(&g_logMutex);
    g_hit0x418968++;
    uint64_t h = g_hit0x418968;
    if (h <= 10) {
        char line[160];
        snprintf(line, sizeof(line), "[HIT_0x418968] count=%llu -> return void\n", (unsigned long long)h);
        appendLogLocked(line);
    }
    pthread_mutex_unlock(&g_logMutex);
    return;
}

static bool redirectArm64(uintptr_t targetAddr, void *replacement, int *outErr) {
    if (outErr) *outErr = 0;
    if (!targetAddr || !replacement) return false;

    const size_t patchSize = 16;
    uintptr_t pageStart = targetAddr & ~(uintptr_t)0x3FFF;
    size_t pageLen = (((targetAddr + patchSize) - pageStart) + 0x3FFF) & ~(size_t)0x3FFF;

    if (mprotect((void *)pageStart, pageLen, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        if (outErr) *outErr = errno;
        return false;
    }

    uint32_t *patchWords = (uint32_t *)targetAddr;
    patchWords[0] = 0x58000050;
    patchWords[1] = 0xD61F0200;
    *(uintptr_t *)(patchWords + 2) = (uintptr_t)replacement;

    mprotect((void *)pageStart, pageLen, PROT_READ | PROT_EXEC);
    sys_icache_invalidate((void *)pageStart, pageLen);
    return true;
}

static void attachLoaderHooks(const struct mach_header *mh, intptr_t slide, const char *imgName) {
    if (!imgName || strstr(imgName, "libloader") == NULL) return;

    pthread_mutex_lock(&g_logMutex);
    if (g_loaderHooked) {
        pthread_mutex_unlock(&g_logMutex);
        return;
    }

    g_loaderBase  = (uintptr_t)mh;
    g_loaderSlide = slide;

    uintptr_t addrPrimary   = g_loaderBase + kOff_Loader_Primary_0x41878c;
    uintptr_t addrSecondary = g_loaderBase + kOff_Loader_Secondary_0x418968;

    int err1 = 0, err2 = 0;
    bool ok1 = redirectArm64(addrPrimary,   (void *)&hooked_0x41878c, &err1);
    bool ok2 = redirectArm64(addrSecondary, (void *)&hooked_0x418968, &err2);
    g_loaderHooked = (ok1 || ok2);

    char msg[512];
    snprintf(msg, sizeof(msg),
             "[LOADER] img=%s base=0x%llx slide=0x%llx\n"
             "[HOOK_0x41878c] ok=%d errno=%d (%s) addr=0x%llx\n"
             "[HOOK_0x418968] ok=%d errno=%d (%s) addr=0x%llx\n",
             imgName,
             (unsigned long long)g_loaderBase,
             (unsigned long long)g_loaderSlide,
             ok1 ? 1 : 0, err1, strerror(err1), (unsigned long long)addrPrimary,
             ok2 ? 1 : 0, err2, strerror(err2), (unsigned long long)addrSecondary);
    appendLogLocked(msg);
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
    attachLoaderHooks(mh, slide, imgName);
}

static id (*orig_alertControllerWithTitle)(id, SEL, NSString *, NSString *, NSInteger) = NULL;
static id hook_alertControllerWithTitle(id self, SEL _cmd, NSString *title, NSString *message, NSInteger style) {
    char detail[512];
    snprintf(detail, sizeof(detail), "title='%s' msg='%s' style=%ld",
             title ? [title UTF8String] : "",
             message ? [message UTF8String] : "",
             (long)style);
    logStackEvent("ALERT", detail);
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
    char detail[256];
    snprintf(detail, sizeof(detail), "sig=%d code=%d faultAddr=0x%llx",
             sig, info ? info->si_code : 0,
             (unsigned long long)(info ? (uintptr_t)info->si_addr : 0));
    logStackEvent("SIGNAL", detail);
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
    char d[64];
    snprintf(d, sizeof(d), "exit(%d)", status);
    logStackEvent("EXIT", d);
    exit(status);
}

__attribute__((used)) void custom__exit(int status) {
    char d[64];
    snprintf(d, sizeof(d), "_exit(%d)", status);
    logStackEvent("_EXIT", d);
    _exit(status);
}

__attribute__((used)) void custom_abort(void) {
    logStackEvent("ABORT", "abort()");
    abort();
}

__attribute__((used)) int custom_raise(int sig) {
    char d[64];
    snprintf(d, sizeof(d), "raise(%d)", sig);
    logStackEvent("RAISE", d);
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
static void initBypass(void) {
    installSignalHandlers();
    logFmt("[CTOR] libloader bypass armed\n");

    Class alertCls = objc_getClass("UIAlertController");
    swizzleClassMethod(alertCls,
                       @selector(alertControllerWithTitle:message:preferredStyle:),
                       (IMP)hook_alertControllerWithTitle,
                       (IMP *)&orig_alertControllerWithTitle);

    _dyld_register_func_for_add_image(&onDyldImageAdded);
}

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <mach-o/dyld.h>
#import <dlfcn.h>
#import <execinfo.h>
#import <signal.h>
#import <pthread.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static FILE *g_logFile = NULL;
static pthread_mutex_t g_logMutex = PTHREAD_MUTEX_INITIALIZER;
static uintptr_t g_unityBase = 0;
static uintptr_t g_unityEnd  = 0;

static void openDumpFileIfNeeded(void) {
    if (g_logFile) return;
    NSArray<NSString *> *paths = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docDir = [paths firstObject];
    if (!docDir) return;
    NSString *fullPath = [docDir stringByAppendingPathComponent:@"il2cpp_dump.txt"];
    g_logFile = fopen([fullPath UTF8String], "a");
}

static void updateUnityBounds(void) {
    if (g_unityBase != 0) return;
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; ++i) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, "UnityFramework") != NULL) {
            g_unityBase = (uintptr_t)_dyld_get_image_header(i);
            g_unityEnd  = g_unityBase + 0x08000000ULL;
            break;
        }
    }
}

static void dumpBacktraceLocked(const char *tag) {
    openDumpFileIfNeeded();
    updateUnityBounds();
    if (!g_logFile) return;

    void *frames[64];
    int n = backtrace(frames, 64);

    fprintf(g_logFile, "=== EVENT: %s (frames=%d, unityBase=0x%llx) ===\n",
            tag ? tag : "unknown", n, (unsigned long long)g_unityBase);

    for (int i = 0; i < n; ++i) {
        uintptr_t addr = (uintptr_t)frames[i];
        Dl_info info;
        memset(&info, 0, sizeof(info));
        dladdr(frames[i], &info);

        const char *fname = info.dli_fname ? strrchr(info.dli_fname, '/') : NULL;
        fname = fname ? (fname + 1) : (info.dli_fname ? info.dli_fname : "?");
        const char *sname = info.dli_sname ? info.dli_sname : "sub";

        if (g_unityBase != 0 && addr >= g_unityBase && addr < g_unityEnd) {
            uintptr_t rva = addr - g_unityBase;
            fprintf(g_logFile, "  #%02d [UnityFramework] RVA=0x%llx (abs=0x%llx) %s\n",
                    i, (unsigned long long)rva, (unsigned long long)addr, sname);
        } else {
            uintptr_t modBase = (uintptr_t)info.dli_fbase;
            uintptr_t off = (modBase != 0 && addr >= modBase) ? (addr - modBase) : 0;
            fprintf(g_logFile, "  #%02d [%s] off=0x%llx (abs=0x%llx) %s\n",
                    i, fname, (unsigned long long)off, (unsigned long long)addr, sname);
        }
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
static void initKillTracer(void) {
    installSignalHandlers();
    logEventWithStack("CTOR", "[KILL_TRACER] installed signal & kill hooks");
}

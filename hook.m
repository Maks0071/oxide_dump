#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <dlfcn.h>
#import <execinfo.h>
#import <pthread.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
            // Беремо запас 128 МБ для фільтрації адрес належності до UnityFramework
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

static void logEventWithStack(const char *fmt, ...) {
    pthread_mutex_lock(&g_logMutex);
    openDumpFileIfNeeded();
    if (g_logFile) {
        va_list args;
        va_start(args, fmt);
        vfprintf(g_logFile, fmt, args);
        va_end(args);
        fputc('\n', g_logFile);
    }
    dumpBacktraceLocked("STACK");
    pthread_mutex_unlock(&g_logMutex);
}

// Перехоплення UIAlertController (+alertControllerWithTitle:message:preferredStyle:)
static id (*orig_alertControllerWithTitle)(id, SEL, NSString *, NSString *, UIAlertControllerStyle) = NULL;
static id hook_alertControllerWithTitle(id self, SEL _cmd, NSString *title, NSString *message, UIAlertControllerStyle style) {
    logEventWithStack("[UIAlertController] title='%s' | message='%s' | style=%ld",
                      title ? [title UTF8String] : "",
                      message ? [message UTF8String] : "",
                      (long)style);
    return orig_alertControllerWithTitle(self, _cmd, title, message, style);
}

// Перехоплення UIViewController (-presentViewController:animated:completion:)
static void (*orig_presentViewController)(id, SEL, UIViewController *, BOOL, void (^)(void)) = NULL;
static void hook_presentViewController(id self, SEL _cmd, UIViewController *vc, BOOL animated, void (^completion)(void)) {
    NSString *clsName = NSStringFromClass([vc class]);
    if ([vc isKindOfClass:[UIAlertController class]]) {
        UIAlertController *ac = (UIAlertController *)vc;
        logEventWithStack("[PresentAlert] vc=%s title='%s' msg='%s'",
                          [clsName UTF8String],
                          ac.title ? [ac.title UTF8String] : "",
                          ac.message ? [ac.message UTF8String] : "");
    } else {
        logEventWithStack("[PresentVC] vc=%s", clsName ? [clsName UTF8String] : "?");
    }
    orig_presentViewController(self, _cmd, vc, animated, completion);
}

// Перехоплення додавання вью / вікон (якщо вікно кастомне на UIView, а не UIAlertController)
static void (*orig_makeKeyAndVisible)(id, SEL) = NULL;
static void hook_makeKeyAndVisible(id self, SEL _cmd) {
    UIWindow *win = (UIWindow *)self;
    NSString *rootCls = win.rootViewController ? NSStringFromClass([win.rootViewController class]) : @"nil";
    logEventWithStack("[UIWindow makeKeyAndVisible] win=%s rootVC=%s",
                      [NSStringFromClass([win class]) UTF8String],
                      [rootCls UTF8String]);
    orig_makeKeyAndVisible(self, _cmd);
}

// Перехоплення реєстрації/підміни ObjC методів
static void swizzleClassMethod(Class cls, SEL sel, IMP newImp, IMP *origImp) {
    Method m = class_getClassMethod(cls, sel);
    if (!m) return;
    *origImp = method_setImplementation(m, newImp);
}

static void swizzleInstanceMethod(Class cls, SEL sel, IMP newImp, IMP *origImp) {
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return;
    *origImp = method_setImplementation(m, newImp);
}

// Перехоплення викликів завершення процесу (щоб зловити момент кіку)
__attribute__((used)) void custom_exit(int status) {
    logEventWithStack("[EXIT] exit(%d) called!", status);
    exit(status);
}

__attribute__((used)) void custom__exit(int status) {
    logEventWithStack("[_EXIT] _exit(%d) called!", status);
    _exit(status);
}

// Підміна через __DATA,__interpose працює в dyld без mprotect на коді!
struct interpose_s {
    void *new_func;
    void *orig_func;
};

__attribute__((used, section("__DATA,__interpose")))
static struct interpose_s interposers[] = {
    { (void *)custom_exit,  (void *)exit },
    { (void *)custom__exit, (void *)_exit },
};

__attribute__((constructor))
static void initIntegrityTracer(void) {
    pthread_mutex_lock(&g_logMutex);
    openDumpFileIfNeeded();
    if (g_logFile) {
        fprintf(g_logFile, "[TRACER] installed UI & exit hooks\n");
        fflush(g_logFile);
    }
    pthread_mutex_unlock(&g_logMutex);

    swizzleClassMethod([UIAlertController class],
                       @selector(alertControllerWithTitle:message:preferredStyle:),
                       (IMP)hook_alertControllerWithTitle,
                       (IMP *)&orig_alertControllerWithTitle);

    swizzleInstanceMethod([UIViewController class],
                          @selector(presentViewController:animated:completion:),
                          (IMP)hook_presentViewController,
                          (IMP *)&orig_presentViewController);

    swizzleInstanceMethod([UIWindow class],
                          @selector(makeKeyAndVisible),
                          (IMP)hook_makeKeyAndVisible,
                          (IMP *)&orig_makeKeyAndVisible);
}

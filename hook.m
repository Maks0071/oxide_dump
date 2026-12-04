#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <execinfo.h>
#include <mach-o/dyld.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DYLD_INTERPOSE(_replacement, _replacee) \
    __attribute__((used)) static struct { \
        const void *replacement; \
        const void *replacee; \
    } _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = { \
        (const void *)(uintptr_t)&_replacement, \
        (const void *)(uintptr_t)&_replacee \
    };

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_swizzled = 0;
static IMP g_orig_alert_imp = NULL;

static void append_log(const char *text) {
    if (!text) return;
    pthread_mutex_lock(&g_lock);
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    if ([paths count] > 0) {
        NSString *filePath = [[paths firstObject] stringByAppendingPathComponent:@"oxide_il2cpp.log"];
        FILE *fp = fopen([filePath UTF8String], "a");
        if (fp != NULL) {
            fputs(text, fp);
            fflush(fp);
            fclose(fp);
        }
    }
    pthread_mutex_unlock(&g_lock);
}

static void copy_nsstring_safe(id obj, char *out, size_t out_len) {
    if (!out || out_len == 0) return;
    out[0] = '\0';
    if (!obj || obj == (id)kCFNull) return;

    const char *raw = NULL;
    if ([obj isKindOfClass:[NSString class]]) {
        raw = [(NSString *)obj UTF8String];
    }
    if (!raw) return;

    size_t j = 0;
    for (size_t i = 0; raw[i] != '\0' && j + 1 < out_len; i++) {
        char c = raw[i];
        out[j++] = (c == '\n' || c == '\r') ? ' ' : c;
    }
    out[j] = '\0';
}

static void dump_backtrace_tag(const char *tag) {
    void *frames[32] = {0};
    int count = backtrace(frames, 32);

    char hdr[192];
    snprintf(hdr, sizeof(hdr), "BT_START | tag=%s | frames=%d\n", tag ? tag : "bt", count);
    append_log(hdr);

    for (int i = 0; i < count; i++) {
        uintptr_t addr = (uintptr_t)frames[i];
        Dl_info info;
        memset(&info, 0, sizeof(info));
        int ok = dladdr(frames[i], &info);

        const char *fname = (ok && info.dli_fname) ? info.dli_fname : "?";
        const char *short_name = strrchr(fname, '/');
        short_name = short_name ? (short_name + 1) : fname;

        uintptr_t base = (ok && info.dli_fbase) ? (uintptr_t)info.dli_fbase : 0;
        uintptr_t off = (base != 0 && addr >= base) ? (addr - base) : 0;
        const char *sname = (ok && info.dli_sname && info.dli_sname[0] != '\0') ? info.dli_sname : "-";

        char line[512];
        snprintf(line, sizeof(line),
                 "  BT[%02d] | mod=%s | addr=0x%lx | base=0x%lx | off=0x%lx | sym=%s\n",
                 i,
                 short_name,
                 (unsigned long)addr,
                 (unsigned long)base,
                 (unsigned long)off,
                 sname);
        append_log(line);
    }
    append_log("BT_END\n");
}

static void on_dyld_image_added(const struct mach_header *mh, intptr_t vmaddr_slide) {
    (void)vmaddr_slide;
    Dl_info info;
    memset(&info, 0, sizeof(info));
    const char *name = (dladdr(mh, &info) && info.dli_fname) ? info.dli_fname : "(unknown)";
    const char *short_name = strrchr(name, '/');
    short_name = short_name ? (short_name + 1) : name;

    if (strstr(short_name, "libloader") != NULL ||
        strstr(short_name, "UnityFramework") != NULL ||
        strstr(short_name, "OXIDE") != NULL) {
        char line[512];
        snprintf(line, sizeof(line), "DYLD_ADD | mod=%s | base=0x%lx | path=%s\n",
                 short_name, (unsigned long)(uintptr_t)mh, name);
        append_log(line);
    }
}

static void hooked_exit(int status) {
    char msg[160];
    snprintf(msg, sizeof(msg), "OBSERVED_EXIT | status=%d (pass-through)\n", status);
    append_log(msg);
    dump_backtrace_tag("exit");
    typedef void (*ExitFn)(int);
    ExitFn orig = (ExitFn)dlsym(RTLD_NEXT, "exit");
    if (orig) orig(status);
    _exit(status);
}

static void hooked__exit(int status) {
    char msg[160];
    snprintf(msg, sizeof(msg), "OBSERVED__EXIT | status=%d (pass-through)\n", status);
    append_log(msg);
    dump_backtrace_tag("_exit");
    typedef void (*_ExitFn)(int);
    _ExitFn orig = (_ExitFn)dlsym(RTLD_NEXT, "_exit");
    if (orig) orig(status);
    __builtin_trap();
}

static void hooked_abort(void) {
    append_log("OBSERVED_ABORT (pass-through)\n");
    dump_backtrace_tag("abort");
    typedef void (*AbortFn)(void);
    AbortFn orig = (AbortFn)dlsym(RTLD_NEXT, "abort");
    if (orig) orig();
    __builtin_trap();
}

DYLD_INTERPOSE(hooked_exit, exit)
DYLD_INTERPOSE(hooked__exit, _exit)
DYLD_INTERPOSE(hooked_abort, abort)

static id hooked_alert_with_title(id self, SEL _cmd, id title, id message, NSInteger preferredStyle) {
    char t_buf[256];
    char m_buf[512];
    copy_nsstring_safe(title, t_buf, sizeof(t_buf));
    copy_nsstring_safe(message, m_buf, sizeof(m_buf));

    char line[832];
    snprintf(line, sizeof(line), "ALERT_SHOWN | style=%ld | title=\"%s\" | msg=\"%s\" (pass-through)\n",
             (long)preferredStyle, t_buf, m_buf);
    append_log(line);

    if (strstr(m_buf, "security threat") != NULL) {
        dump_backtrace_tag("security_alert");
    }

    typedef id (*AlertFn)(id, SEL, id, id, NSInteger);
    AlertFn orig_fn = (AlertFn)g_orig_alert_imp;
    if (orig_fn != NULL) {
        return orig_fn(self, _cmd, title, message, preferredStyle);
    }
    return nil;
}

static void install_alert_hook(void) {
    pthread_mutex_lock(&g_lock);
    if (g_swizzled) {
        pthread_mutex_unlock(&g_lock);
        return;
    }
    g_swizzled = 1;
    pthread_mutex_unlock(&g_lock);

    Class alert_cls = objc_getClass("UIAlertController");
    if (!alert_cls) {
        append_log("ALERT_HOOK_WAIT_CLASS\n");
        return;
    }

    Class meta_cls = object_getClass(alert_cls);
    SEL sel = @selector(alertControllerWithTitle:message:preferredStyle:);
    Method m = class_getClassMethod(alert_cls, sel);
    if (!meta_cls || !m) {
        append_log("ALERT_HOOK_NO_METHOD\n");
        return;
    }

    const char *types = method_getTypeEncoding(m);
    IMP prev = class_replaceMethod(meta_cls, sel, (IMP)hooked_alert_with_title, types);
    if (prev != NULL) {
        g_orig_alert_imp = prev;
        append_log("ALERT_HOOK_OK\n");
    } else {
        g_orig_alert_imp = method_getImplementation(m);
        append_log("ALERT_HOOK_REPLACED_NEW\n");
    }
}

__attribute__((constructor))
static void dylib_entry(void) {
    append_log("DYLIB_CONSTRUCTOR_START (passive)\n");
    _dyld_register_func_for_add_image(on_dyld_image_added);
    install_alert_hook();
}

#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <execinfo.h>
#include <mach-o/dyld.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_swizzled = 0;
static int g_env_dumped = 0;
static IMP g_orig_alert_imp = NULL;

static void append_log(const char *text) {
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

static void dump_env_vars_and_paths(void) {
    const char *keys[] = {
        "HOME",
        "TMPDIR",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
        "CFFIXED_USER_HOME"
    };
    size_t nkeys = sizeof(keys) / sizeof(keys[0]);

    for (size_t i = 0; i < nkeys; i++) {
        const char *val = getenv(keys[i]);
        char line[600];
        snprintf(line, sizeof(line), "  ENV_VAR | %s=%s\n", keys[i], val ? val : "(null)");
        append_log(line);
    }

    NSString *homeDir = NSHomeDirectory();
    NSString *tmpDir = NSTemporaryDirectory();
    char p_line[900];
    snprintf(p_line, sizeof(p_line), "  SYS_DIRS | home=%s | tmp=%s\n",
             homeDir ? [homeDir UTF8String] : "(null)",
             tmpDir ? [tmpDir UTF8String] : "(null)");
    append_log(p_line);
}

static void dump_bundle_and_images(const char *tag) {
    char hdr[160];
    snprintf(hdr, sizeof(hdr), "ENV_START | tag=%s\n", tag ? tag : "env");
    append_log(hdr);

    dump_env_vars_and_paths();

    NSBundle *mainBundle = [NSBundle mainBundle];
    NSString *bundlePath = [mainBundle bundlePath];
    NSDictionary *infoDict = [mainBundle infoDictionary];
    NSString *bundleId = [infoDict objectForKey:@"CFBundleIdentifier"];
    NSString *shortVer = [infoDict objectForKey:@"CFBundleShortVersionString"];
    NSString *buildVer = [infoDict objectForKey:@"CFBundleVersion"];

    char info_line[640];
    snprintf(info_line, sizeof(info_line), "  BUNDLE_INFO | id=%s | ver=%s (%s)\n",
             bundleId ? [bundleId UTF8String] : "(null)",
             shortVer ? [shortVer UTF8String] : "(null)",
             buildVer ? [buildVer UTF8String] : "(null)");
    append_log(info_line);

    if (bundlePath) {
        char b_line[600];
        snprintf(b_line, sizeof(b_line), "  BUNDLE_PATH | %s\n", [bundlePath UTF8String]);
        append_log(b_line);

        NSFileManager *fm = [NSFileManager defaultManager];
        NSString *provPath = [bundlePath stringByAppendingPathComponent:@"embedded.mobileprovision"];
        NSString *sigPath = [bundlePath stringByAppendingPathComponent:@"_CodeSignature/CodeResources"];
        BOOL hasProv = [fm fileExistsAtPath:provPath];
        BOOL hasSig = [fm fileExistsAtPath:sigPath];
        NSArray<NSString *> *rootItems = [fm contentsOfDirectoryAtPath:bundlePath error:nil];

        char sig_line[320];
        snprintf(sig_line, sizeof(sig_line),
                 "  BUNDLE_SIG | mobileprovision=%s | code_resources=%s | root_items=%lu\n",
                 hasProv ? "YES" : "NO",
                 hasSig ? "YES" : "NO",
                 (unsigned long)(rootItems ? [rootItems count] : 0));
        append_log(sig_line);

        NSString *fwPath = [bundlePath stringByAppendingPathComponent:@"Frameworks"];
        NSArray<NSString *> *fwItems = [fm contentsOfDirectoryAtPath:fwPath error:nil];
        if (fwItems) {
            char fhdr[128];
            snprintf(fhdr, sizeof(fhdr), "  FRAMEWORKS_DIR | count=%lu\n", (unsigned long)[fwItems count]);
            append_log(fhdr);
            for (NSString *item in fwItems) {
                char iline[384];
                snprintf(iline, sizeof(iline), "    FW_ITEM | %s\n", [item UTF8String]);
                append_log(iline);
            }
        }
    }

    uint32_t img_count = _dyld_image_count();
    char ihdr[160];
    snprintf(ihdr, sizeof(ihdr), "  DYLD_IMAGES | total=%u\n", img_count);
    append_log(ihdr);

    for (uint32_t i = 0; i < img_count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        if (strstr(name, "/System/Library/") == NULL && strstr(name, "/usr/lib/") == NULL) {
            const struct mach_header *mh = _dyld_get_image_header(i);
            char mline[640];
            snprintf(mline, sizeof(mline), "    IMG[%u] | base=0x%lx | %s\n",
                     i, (unsigned long)(uintptr_t)mh, name);
            append_log(mline);
        }
    }

    append_log("ENV_END\n");
}

static void *alive_check_thread(void *arg) {
    (void)arg;
    sleep(3);
    append_log("STILL_ALIVE_AFTER_3S\n");
    return NULL;
}

static void *env_worker_thread(void *arg) {
    (void)arg;
    usleep(500000);
    pthread_mutex_lock(&g_lock);
    if (!g_env_dumped) {
        g_env_dumped = 1;
        pthread_mutex_unlock(&g_lock);
        dump_bundle_and_images("after_500ms");
    } else {
        pthread_mutex_unlock(&g_lock);
    }
    return NULL;
}

static void dump_backtrace_on_alert(void) {
    void *frames[32] = {0};
    int count = backtrace(frames, 32);

    char hdr[128];
    snprintf(hdr, sizeof(hdr), "BT_START | frames=%d\n", count);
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

static id hooked_alert_with_title(id self, SEL _cmd, id title, id message, NSInteger preferredStyle) {
    char t_buf[256];
    char m_buf[512];
    copy_nsstring_safe(title, t_buf, sizeof(t_buf));
    copy_nsstring_safe(message, m_buf, sizeof(m_buf));

    char line[832];
    snprintf(line, sizeof(line), "ALERT_SHOWN | style=%ld | title=\"%s\" | msg=\"%s\"\n",
             (long)preferredStyle, t_buf, m_buf);
    append_log(line);

    if (strstr(m_buf, "security threat") != NULL) {
        append_log("BLOCKING_SECURITY_ALERT_UI\n");
        dump_bundle_and_images("on_security_alert");
        dump_backtrace_on_alert();

        pthread_t atid;
        pthread_create(&atid, NULL, alive_check_thread, NULL);
        pthread_detach(atid);

        return nil;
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
    append_log("DYLIB_CONSTRUCTOR_START\n");
    install_alert_hook();
    pthread_t tid;
    pthread_create(&tid, NULL, env_worker_thread, NULL);
    pthread_detach(tid);
}

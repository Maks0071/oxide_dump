#import <Foundation/Foundation.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_swizzled = 0;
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

static id hooked_alert_with_title(id self, SEL _cmd, id title, id message, NSInteger preferredStyle) {
    char t_buf[256];
    char m_buf[512];
    copy_nsstring_safe(title, t_buf, sizeof(t_buf));
    copy_nsstring_safe(message, m_buf, sizeof(m_buf));

    char line[832];
    snprintf(line, sizeof(line), "ALERT_SHOWN | style=%ld | title=\"%s\" | msg=\"%s\"\n",
             (long)preferredStyle, t_buf, m_buf);
    append_log(line);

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
}

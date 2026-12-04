#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_swizzled = 0;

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

static void sanitize_text(NSString *str, char *out, size_t out_len) {
    if (!out || out_len == 0) return;
    out[0] = '\0';
    if (!str || ![str isKindOfClass:[NSString class]]) return;

    const char *raw = [str UTF8String];
    if (!raw) return;

    size_t j = 0;
    for (size_t i = 0; raw[i] != '\0' && j + 1 < out_len; i++) {
        char c = raw[i];
        if (c == '\n' || c == '\r') {
            out[j++] = ' ';
        } else {
            out[j++] = c;
        }
    }
    out[j] = '\0';
}

@interface UIAlertController (OxideHook)
+ (instancetype)oxide_alertControllerWithTitle:(nullable NSString *)title
                                       message:(nullable NSString *)message
                                preferredStyle:(UIAlertControllerStyle)preferredStyle;
@end

@implementation UIAlertController (OxideHook)

+ (instancetype)oxide_alertControllerWithTitle:(nullable NSString *)title
                                       message:(nullable NSString *)message
                                preferredStyle:(UIAlertControllerStyle)preferredStyle {
    char t_buf[256];
    char m_buf[512];
    sanitize_text(title, t_buf, sizeof(t_buf));
    sanitize_text(message, m_buf, sizeof(m_buf));

    char line[832];
    snprintf(line, sizeof(line), "ALERT_SHOWN | style=%ld | title=\"%s\" | msg=\"%s\"\n",
             (long)preferredStyle, t_buf, m_buf);
    append_log(line);

    return [self oxide_alertControllerWithTitle:title
                                        message:message
                                 preferredStyle:preferredStyle];
}

@end

static void install_alert_swizzle(void) {
    pthread_mutex_lock(&g_lock);
    if (g_swizzled) {
        pthread_mutex_unlock(&g_lock);
        return;
    }
    g_swizzled = 1;
    pthread_mutex_unlock(&g_lock);

    Class cls = [UIAlertController class];
    SEL orig_sel = @selector(alertControllerWithTitle:message:preferredStyle:);
    SEL hook_sel = @selector(oxide_alertControllerWithTitle:message:preferredStyle:);

    Method orig_method = class_getClassMethod(cls, orig_sel);
    Method hook_method = class_getClassMethod(cls, hook_sel);

    char status[256];
    if (orig_method && hook_method) {
        method_exchangeImplementations(orig_method, hook_method);
        snprintf(status, sizeof(status), "ALERT_SWIZZLE_OK | cls=%s\n", class_getName(cls));
    } else {
        snprintf(status, sizeof(status), "ALERT_SWIZZLE_FAIL | orig=%p | hook=%p\n",
                 (void *)orig_method, (void *)hook_method);
    }
    append_log(status);
}

__attribute__((constructor))
static void dylib_entry(void) {
    append_log("DYLIB_CONSTRUCTOR_START\n");
    install_alert_swizzle();
}

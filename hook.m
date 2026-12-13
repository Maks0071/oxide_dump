#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <stdint.h>
#import <stddef.h>
#import <stdarg.h>
#import <string.h>
#import <stdio.h>
#include <pthread.h>
#include <dlfcn.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#import <mach/mach.h>
#import <mach/vm_map.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <substrate.h>

static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
static NSString *g_log_path = nil;
static NSDateFormatter *g_time_fmt = nil;
static int g_nsstr_seen_total = 0;
static int g_nsstr_logged_count = 0;
static BOOL g_nsstr_hooked = NO;
static BOOL g_alert_hooked = NO;

static NSString *init_log_file_path(void) {
    NSArray<NSString *> *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *dir = docs.firstObject ?: NSTemporaryDirectory();
    NSString *path = [dir stringByAppendingPathComponent:@"oxide_bt.log"];

    if (![[NSFileManager defaultManager] fileExistsAtPath:path]) {
        [[NSFileManager defaultManager] createFileAtPath:path contents:[NSData data] attributes:@{
            NSFileProtectionKey: NSFileProtectionNone
        }];
    } else {
        [[NSFileManager defaultManager] setAttributes:@{
            NSFileProtectionKey: NSFileProtectionNone
        } ofItemAtPath:path error:nil];
    }
    return path;
}

static void bt_log(NSString *format, ...) {
    if (!format) return;
    va_list args;
    va_start(args, format);
    NSString *msg = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);

    NSLog(@"%@", msg);

    pthread_mutex_lock(&g_log_lock);
    if (!g_log_path) {
        g_log_path = init_log_file_path();
    }
    if (!g_time_fmt) {
        g_time_fmt = [[NSDateFormatter alloc] init];
        g_time_fmt.dateFormat = @"HH:mm:ss.SSS";
    }

    NSString *ts = [g_time_fmt stringFromDate:[NSDate date]];
    uint64_t tid = 0;
    pthread_threadid_np(NULL, &tid);

    NSString *line = [NSString stringWithFormat:@"[%@] [tid:%llu] %@\n", ts, (unsigned long long)tid, msg];
    NSData *data = [line dataUsingEncoding:NSUTF8StringEncoding];

    FILE *fp = fopen([g_log_path UTF8String], "ab");
    if (fp) {
        fwrite([data bytes], 1, [data length], fp);
        fflush(fp);
        fclose(fp);
    }
    pthread_mutex_unlock(&g_log_lock);
}

static BOOL is_readable_ptr(uintptr_t addr, size_t size) {
    if (addr == 0 || size == 0 || (addr & 0x7) != 0) {
        return NO;
    }

    vm_address_t region_addr = (vm_address_t)addr;
    vm_size_t region_size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t info_cnt = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object_name = MACH_PORT_NULL;

    kern_return_t kr = vm_region_64(
        mach_task_self(),
        &region_addr,
        &region_size,
        VM_REGION_BASIC_INFO_64,
        (vm_region_info_t)&info,
        &info_cnt,
        &object_name
    );

    if (kr != KERN_SUCCESS) {
        return NO;
    }

    uintptr_t start = (uintptr_t)region_addr;
    uintptr_t end = start + (uintptr_t)region_size;
    if (addr < start || (addr + size) > end || (addr + size) < addr) {
        return NO;
    }

    return (info.protection & VM_PROT_READ) != 0;
}

static BOOL is_readable_bytes(uintptr_t addr, size_t len) {
    if (addr == 0 || len == 0) return NO;
    uintptr_t page_start = addr & ~(uintptr_t)0xfff;
    uintptr_t page_end = (addr + len + 0xfff) & ~(uintptr_t)0xfff;
    if (page_end < page_start) return NO;

    for (uintptr_t cur = page_start; cur < page_end; cur += 0x1000) {
        vm_address_t reg_addr = (vm_address_t)cur;
        vm_size_t reg_size = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t obj = MACH_PORT_NULL;
        kern_return_t kr = vm_region_64(
            mach_task_self(),
            &reg_addr,
            &reg_size,
            VM_REGION_BASIC_INFO_64,
            (vm_region_info_t)&info,
            &cnt,
            &obj
        );
        if (kr != KERN_SUCCESS || (info.protection & VM_PROT_READ) == 0) {
            return NO;
        }
    }
    return YES;
}

static BOOL str_contains_case_insensitive(const char *haystack, const char *needle) {
    if (!haystack || !needle || !*needle) return NO;
    size_t nlen = strlen(needle);
    for (const char *p = haystack; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return YES;
    }
    return NO;
}

static void log_cstr_early(const char *tag, const char *s) {
    if (!s || g_nsstr_logged_count >= 800) return;
    if (!is_readable_bytes((uintptr_t)s, 8)) return;

    char buf[256];
    size_t i = 0;
    for (; i < sizeof(buf) - 1; i++) {
        if (((uintptr_t)(s + i) & 0xfff) == 0 && i > 0) {
            if (!is_readable_bytes((uintptr_t)(s + i), 1)) break;
        }
        char c = s[i];
        if (c == '\0') break;
        buf[i] = (c >= 32 && c < 127) ? c : '.';
    }
    buf[i] = '\0';
    if (i == 0) return;

    g_nsstr_seen_total++;

    BOOL match = (g_nsstr_seen_total <= 120) ||
                 str_contains_case_insensitive(buf, "oxide") ||
                 str_contains_case_insensitive(buf, "threat") ||
                 str_contains_case_insensitive(buf, "support") ||
                 str_contains_case_insensitive(buf, "ref") ||
                 str_contains_case_insensitive(buf, "security") ||
                 str_contains_case_insensitive(buf, "loadcontrol") ||
                 str_contains_case_insensitive(buf, "lsign") ||
                 str_contains_case_insensitive(buf, "libloader") ||
                 str_contains_case_insensitive(buf, "error") ||
                 str_contains_case_insensitive(buf, "fail") ||
                 str_contains_case_insensitive(buf, "cheat") ||
                 str_contains_case_insensitive(buf, "hook") ||
                 str_contains_case_insensitive(buf, "jail") ||
                 str_contains_case_insensitive(buf, "api-");

    if (match) {
        g_nsstr_logged_count++;
        bt_log(@"[NSSTR:%s tot=%d #%d] '%s'", tag, g_nsstr_seen_total, g_nsstr_logged_count, buf);
    }
}

static IMP g_orig_stringWithUTF8String = NULL;
static id hooked_stringWithUTF8String(id self, SEL _cmd, const char *nullTerminatedCString) {
    log_cstr_early("cls_utf8", nullTerminatedCString);
    return ((id (*)(id, SEL, const char *))g_orig_stringWithUTF8String)(self, _cmd, nullTerminatedCString);
}

static IMP g_orig_initWithUTF8String = NULL;
static id hooked_initWithUTF8String(id self, SEL _cmd, const char *nullTerminatedCString) {
    log_cstr_early("init_utf8", nullTerminatedCString);
    return ((id (*)(id, SEL, const char *))g_orig_initWithUTF8String)(self, _cmd, nullTerminatedCString);
}

static void install_nsstring_hooks(void) {
    if (g_nsstr_hooked) return;
    Class nsStr = objc_getClass("NSString");
    if (!nsStr) return;

    Method mCls = class_getClassMethod(nsStr, @selector(stringWithUTF8String:));
    Method mInst = class_getInstanceMethod(nsStr, @selector(initWithUTF8String:));
    if (mCls && mInst) {
        g_orig_stringWithUTF8String = method_getImplementation(mCls);
        g_orig_initWithUTF8String = method_getImplementation(mInst);
        method_setImplementation(mCls, (IMP)hooked_stringWithUTF8String);
        method_setImplementation(mInst, (IMP)hooked_initWithUTF8String);
        g_nsstr_hooked = YES;
        bt_log(@"[NSSTR_HOOK] Installed stringWithUTF8String: & initWithUTF8String:");
    }
}

static const char *short_image_name(const char *full_path) {
    if (!full_path || *full_path == '\0') {
        return "<unknown>";
    }
    const char *slash = strrchr(full_path, '/');
    return slash ? (slash + 1) : full_path;
}

static uintptr_t image_base_for_addr(uintptr_t addr, const char **out_name, intptr_t *out_slide) {
    Dl_info info;
    memset(&info, 0, sizeof(info));
    if (dladdr((const void *)addr, &info) != 0 && info.dli_fbase != NULL) {
        if (out_name) {
            *out_name = short_image_name(info.dli_fname);
        }
        if (out_slide) {
            *out_slide = 0;
            uint32_t count = _dyld_image_count();
            for (uint32_t i = 0; i < count; i++) {
                if ((const void *)_dyld_get_image_header(i) == info.dli_fbase) {
                    *out_slide = _dyld_get_image_vmaddr_slide(i);
                    break;
                }
            }
        }
        return (uintptr_t)info.dli_fbase;
    }
    if (out_name) {
        *out_name = "<unknown>";
    }
    if (out_slide) {
        *out_slide = 0;
    }
    return 0;
}

static void dump_loaded_images(void) {
    uint32_t count = _dyld_image_count();
    bt_log(@"[IMAGES] Count=%u", count);
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        const struct mach_header *hdr = _dyld_get_image_header(i);
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        if (name && (strstr(name, "OXIDE") || strstr(name, "libloader") || strstr(name, "LoadControl") || strstr(name, "UnityFramework") || i < 5 || i > count - 6)) {
            bt_log(@"[IMG #%03u] %s | hdr=%p | slide=0x%lx", i, short_image_name(name), hdr, (long)slide);
        }
    }
}

static void dump_backtrace_x29(const char *tag, int max_frames) {
    if (max_frames <= 0) max_frames = 24;
    if (max_frames > 64) max_frames = 64;

    uintptr_t fp = (uintptr_t)__builtin_frame_address(0);
    bt_log(@"[BT:%s] Start fp=0x%lx", tag ? tag : "trace", (unsigned long)fp);

    for (int i = 0; i < max_frames; i++) {
        if (!is_readable_ptr(fp, sizeof(uintptr_t) * 2)) {
            bt_log(@"[BT:%s]  #%02d stop: unreadable/unaligned fp=0x%lx",
                   tag ? tag : "trace", i, (unsigned long)fp);
            break;
        }

        uintptr_t next_fp = *(const uintptr_t *)(fp + 0x0);
        uintptr_t lr = *(const uintptr_t *)(fp + 0x8);

        if (lr == 0) {
            bt_log(@"[BT:%s]  #%02d lr=0x0 (end)", tag ? tag : "trace", i);
            break;
        }

        uintptr_t call_addr = (lr >= 4) ? (lr - 4) : lr;
        const char *mod_name = NULL;
        intptr_t slide = 0;
        uintptr_t base = image_base_for_addr(call_addr, &mod_name, &slide);

        if (base != 0 && call_addr >= base) {
            uintptr_t rva = call_addr - base;
            bt_log(@"[BT:%s]  #%02d %s + 0x%lx (slide=0x%lx, lr=0x%lx, fp=0x%lx)",
                   tag ? tag : "trace", i, mod_name, (unsigned long)rva,
                   (long)slide, (unsigned long)lr, (unsigned long)fp);
        } else {
            bt_log(@"[BT:%s]  #%02d %s addr=0x%lx (lr=0x%lx, fp=0x%lx)",
                   tag ? tag : "trace", i, mod_name, (unsigned long)call_addr,
                   (unsigned long)lr, (unsigned long)fp);
        }

        if (next_fp == 0 || next_fp == fp || next_fp <= fp) {
            break;
        }
        fp = next_fp;
    }
}

static BOOL is_security_threat_alert(NSString *title, NSString *message) {
    NSString *t = title ?: @"";
    NSString *m = message ?: @"";
    return ([m rangeOfString:@"OXIDE detected a potential security threat" options:NSCaseInsensitiveSearch].location != NSNotFound) ||
           ([m rangeOfString:@"Support REF:" options:NSCaseInsensitiveSearch].location != NSNotFound) ||
           ([t rangeOfString:@"security threat" options:NSCaseInsensitiveSearch].location != NSNotFound);
}

static IMP g_orig_presentViewController = NULL;

static void hooked_presentViewController(id self, SEL _cmd, id vc, BOOL animated, void (^completion)(void)) {
    Class alertCls = objc_getClass("UIAlertController");
    if (vc && alertCls && [vc isKindOfClass:alertCls]) {
        NSString *title = ((id (*)(id, SEL))objc_msgSend)(vc, @selector(title)) ?: @"";
        NSString *message = ((id (*)(id, SEL))objc_msgSend)(vc, @selector(message)) ?: @"";
        NSArray *actions = ((id (*)(id, SEL))objc_msgSend)(vc, @selector(actions)) ?: @[];

        BOOL blockThisAlert = is_security_threat_alert(title, message);
        bt_log(@"[ALERT%@] UIAlertController title='%@' message='%@' actions=%lu",
               blockThisAlert ? @"_BLOCKED" : @"",
               title, message, (unsigned long)actions.count);
        for (id act in actions) {
            NSString *actTitle = ((id (*)(id, SEL))objc_msgSend)(act, @selector(title)) ?: @"";
            NSInteger style = ((NSInteger (*)(id, SEL))objc_msgSend)(act, @selector(style));
            bt_log(@"[ALERT_ACT] title='%@' style=%ld", actTitle, (long)style);
        }
        dump_backtrace_x29("UIAlertController", 32);

        if (blockThisAlert) {
            if (completion) {
                completion();
            }
            return;
        }
    }

    if (g_orig_presentViewController) {
        ((void (*)(id, SEL, id, BOOL, void (^)(void)))g_orig_presentViewController)(
            self, _cmd, vc, animated, completion);
    }
}

static void install_alert_hook(void) {
    if (g_alert_hooked) return;
    Class vcClass = objc_getClass("UIViewController");
    if (!vcClass) {
        bt_log(@"[ALERT_HOOK] UIViewController class not yet available");
        return;
    }
    SEL sel = @selector(presentViewController:animated:completion:);
    Method m = class_getInstanceMethod(vcClass, sel);
    if (!m) {
        bt_log(@"[ALERT_HOOK] presentViewController method not found");
        return;
    }
    g_orig_presentViewController = method_getImplementation(m);
    method_setImplementation(m, (IMP)hooked_presentViewController);
    g_alert_hooked = YES;
    bt_log(@"[ALERT_HOOK] Hooked UIViewController presentViewController:animated:completion:");
}

static void (*g_orig_exit)(int) __attribute__((noreturn)) = NULL;
static void hooked_exit(int code) __attribute__((noreturn)) {
    bt_log(@"[TERM:exit] code=%d (0x%x)", code, (unsigned int)code);
    dump_backtrace_x29("exit", 32);
    if (g_orig_exit) {
        g_orig_exit(code);
    }
    _exit(code);
}

static void (*g_orig__exit)(int) __attribute__((noreturn)) = NULL;
static void hooked__exit(int code) __attribute__((noreturn)) {
    bt_log(@"[TERM:_exit] code=%d (0x%x)", code, (unsigned int)code);
    dump_backtrace_x29("_exit", 32);
    if (g_orig__exit) {
        g_orig__exit(code);
    }
    __builtin_trap();
}

static void (*g_orig_abort)(void) __attribute__((noreturn)) = NULL;
static void hooked_abort(void) __attribute__((noreturn)) {
    bt_log(@"[TERM:abort] called");
    dump_backtrace_x29("abort", 32);
    if (g_orig_abort) {
        g_orig_abort();
    }
    __builtin_trap();
}

static int (*g_orig_raise)(int) = NULL;
static int hooked_raise(int sig) {
    bt_log(@"[TERM:raise] sig=%d", sig);
    dump_backtrace_x29("raise", 32);
    return g_orig_raise ? g_orig_raise(sig) : 0;
}

static int (*g_orig_kill)(pid_t, int) = NULL;
static int hooked_kill(pid_t pid, int sig) {
    bt_log(@"[TERM:kill] pid=%d sig=%d", (int)pid, sig);
    dump_backtrace_x29("kill", 32);
    return g_orig_kill ? g_orig_kill(pid, sig) : -1;
}

static void (*g_orig_objc_terminate)(void) __attribute__((noreturn)) = NULL;
static void hooked_objc_terminate(void) __attribute__((noreturn)) {
    bt_log(@"[TERM:objc_terminate] called");
    dump_backtrace_x29("objc_terminate", 32);
    if (g_orig_objc_terminate) {
        g_orig_objc_terminate();
    }
    __builtin_trap();
}

static void install_term_hooks(void) {
    void *sym_exit = dlsym(RTLD_DEFAULT, "exit");
    if (sym_exit) {
        MSHookFunction(sym_exit, (void *)hooked_exit, (void **)&g_orig_exit);
    }
    void *sym__exit = dlsym(RTLD_DEFAULT, "_exit");
    if (sym__exit) {
        MSHookFunction(sym__exit, (void *)hooked__exit, (void **)&g_orig__exit);
    }
    void *sym_abort = dlsym(RTLD_DEFAULT, "abort");
    if (sym_abort) {
        MSHookFunction(sym_abort, (void *)hooked_abort, (void **)&g_orig_abort);
    }
    void *sym_raise = dlsym(RTLD_DEFAULT, "raise");
    if (sym_raise) {
        MSHookFunction(sym_raise, (void *)hooked_raise, (void **)&g_orig_raise);
    }
    void *sym_kill = dlsym(RTLD_DEFAULT, "kill");
    if (sym_kill) {
        MSHookFunction(sym_kill, (void *)hooked_kill, (void **)&g_orig_kill);
    }
    void *sym_objc_term = dlsym(RTLD_DEFAULT, "objc_terminate");
    if (sym_objc_term) {
        MSHookFunction(sym_objc_term, (void *)hooked_objc_terminate, (void **)&g_orig_objc_terminate);
    }
    bt_log(@"[TERM_HOOK] Installed exit/_exit/abort/raise/kill/objc_terminate hooks");
}

static void on_image_added(const struct mach_header *mh, intptr_t vmaddr_slide) {
    Dl_info info;
    if (dladdr(mh, &info) && info.dli_fname) {
        const char *short_name = short_image_name(info.dli_fname);
        if (strstr(short_name, "libloader") || strstr(short_name, "OXIDE") || strstr(short_name, "LoadControl")) {
            bt_log(@"[DYLD_ADD] %s hdr=%p slide=0x%lx", short_name, mh, (long)vmaddr_slide);
            dump_backtrace_x29("dyld_add", 16);
        }
    }
}

__attribute__((constructor))
static void on_lsign_dylib_load(void) {
    g_log_path = init_log_file_path();
    bt_log(@"=== [OXIDE_BT] Loaded via LSign | log=%@ ===", g_log_path);
    dump_loaded_images();
    dump_backtrace_x29("ctor", 24);

    install_nsstring_hooks();
    install_alert_hook();
    install_term_hooks();

    dispatch_async(dispatch_get_main_queue(), ^{
        install_nsstring_hooks();
        install_alert_hook();
        dump_backtrace_x29("main_queue_ready", 20);
    });

    _dyld_register_func_for_add_image(on_image_added);
}

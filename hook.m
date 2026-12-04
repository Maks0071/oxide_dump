#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef void (*MSHookFunction_t)(void *symbol, void *replace, void **result);

static const uintptr_t kInitOffset = 0x01b71518;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_hook_installed = 0;
static uint64_t g_call_count = 0;

static void *(*orig_init_fn)(void *arg0, void *arg1, void *arg2, void *arg3) = NULL;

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

static int is_readable_addr(uintptr_t addr, size_t len) {
    if (addr == 0 || len == 0) return 0;
    vm_address_t region_addr = (vm_address_t)addr;
    vm_size_t region_size = 0;
    mach_msg_type_number_t info_count = VM_REGION_BASIC_INFO_COUNT_64;
    vm_region_basic_info_data_64_t info;
    mach_port_t object_name = MACH_PORT_NULL;

    kern_return_t kr = vm_region_64(mach_task_self(),
                                    &region_addr,
                                    &region_size,
                                    VM_REGION_BASIC_INFO_64,
                                    (vm_region_info_t)&info,
                                    &info_count,
                                    &object_name);
    if (kr != KERN_SUCCESS) return 0;
    if (addr < region_addr) return 0;
    if ((addr + len) > (region_addr + region_size)) return 0;
    return (info.protection & VM_PROT_READ) != 0;
}

static void extract_safe_cstr(uintptr_t ptr, char *out, size_t out_len) {
    out[0] = '\0';
    if (!is_readable_addr(ptr, 4)) return;

    char buf[96];
    memset(buf, 0, sizeof(buf));
    size_t to_copy = sizeof(buf) - 1;
    if (!is_readable_addr(ptr, to_copy)) {
        to_copy = 16;
        if (!is_readable_addr(ptr, to_copy)) return;
    }
    memcpy(buf, (const void *)ptr, to_copy);
    buf[to_copy] = '\0';

    int printable = 0;
    size_t j = 0;
    for (size_t i = 0; i < to_copy && buf[i] != '\0'; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c >= 0x20 && c <= 0x7e) {
            out[j++] = (char)c;
            printable++;
        } else {
            break;
        }
    }
    out[j] = '\0';
    if (printable < 2) {
        out[0] = '\0';
    }
}

static void log_arg0_fields(void *arg0) {
    uintptr_t p = (uintptr_t)arg0;
    if (!is_readable_addr(p, sizeof(uintptr_t) * 16)) return;

    uintptr_t slots[16] = {0};
    memcpy(slots, (const void *)p, sizeof(slots));

    char found_names[320] = {0};
    size_t pos = 0;
    for (int idx = 0; idx < 16; idx++) {
        char candidate[96] = {0};
        extract_safe_cstr(slots[idx], candidate, sizeof(candidate));
        if (candidate[0] != '\0') {
            int n = snprintf(found_names + pos, sizeof(found_names) - pos,
                             "[+%d]=%s ", idx * 8, candidate);
            if (n > 0 && pos + (size_t)n < sizeof(found_names)) {
                pos += (size_t)n;
            }
        }
    }

    if (found_names[0] != '\0') {
        char line[512];
        snprintf(line, sizeof(line), "  ARG0_STR | x0=0x%lx | %s\n",
                 (unsigned long)p, found_names);
        append_log(line);
    }
}

static void *hooked_init_fn(void *arg0, void *arg1, void *arg2, void *arg3) {
    uint64_t n = 0;
    pthread_mutex_lock(&g_lock);
    g_call_count++;
    n = g_call_count;
    pthread_mutex_unlock(&g_lock);

    if (n <= 40 || (n % 250 == 0)) {
        char line[256];
        snprintf(line, sizeof(line), "CALL #%llu | x0=0x%lx | x1=0x%lx\n",
                 (unsigned long long)n,
                 (unsigned long)(uintptr_t)arg0,
                 (unsigned long)(uintptr_t)arg1);
        append_log(line);
        if (n <= 40) {
            log_arg0_fields(arg0);
        }
    }

    if (orig_init_fn != NULL) {
        return orig_init_fn(arg0, arg1, arg2, arg3);
    }
    return NULL;
}

static MSHookFunction_t resolve_ms_hook(void) {
    MSHookFunction_t fn = (MSHookFunction_t)dlsym(RTLD_DEFAULT, "MSHookFunction");
    if (fn != NULL) return fn;

    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    (void)paths;
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *img_name = _dyld_get_image_name(i);
        if (img_name != NULL && strstr(img_name, "libsubstrate") != NULL) {
            void *h = dlopen(img_name, RTLD_LAZY);
            if (h != NULL) {
                fn = (MSHookFunction_t)dlsym(h, "MSHookFunction");
                if (fn != NULL) return fn;
            }
        }
    }
    return NULL;
}

static void try_hook_unity(const struct mach_header *mh, const char *name) {
    pthread_mutex_lock(&g_lock);
    if (g_hook_installed) {
        pthread_mutex_unlock(&g_lock);
        return;
    }
    g_hook_installed = 1;
    pthread_mutex_unlock(&g_lock);

    uintptr_t target = (uintptr_t)mh + kInitOffset;
    MSHookFunction_t ms_hook = resolve_ms_hook();

    char info[512];
    snprintf(info, sizeof(info), "HOOK_TRY | img=%s | target=0x%lx | ms_found=%d\n",
             name, (unsigned long)target, ms_hook != NULL ? 1 : 0);
    append_log(info);

    if (ms_hook != NULL && is_readable_addr(target, 16)) {
        ms_hook((void *)target, (void *)hooked_init_fn, (void **)&orig_init_fn);
        char ok_line[256];
        snprintf(ok_line, sizeof(ok_line), "HOOK_DONE | orig=0x%lx\n",
                 (unsigned long)(uintptr_t)orig_init_fn);
        append_log(ok_line);
    }
}

static void check_image(const struct mach_header *mh, intptr_t slide) {
    (void)slide;
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        if (_dyld_get_image_header(i) == mh) {
            const char *name = _dyld_get_image_name(i);
            if (name != NULL && strstr(name, "UnityFramework") != NULL) {
                try_hook_unity(mh, name);
            }
            break;
        }
    }
}

static void on_image_added(const struct mach_header *mh, intptr_t slide) {
    check_image(mh, slide);
}

__attribute__((constructor))
static void dylib_entry(void) {
    append_log("DYLIB_CONSTRUCTOR_START\n");
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const struct mach_header *hdr = _dyld_get_image_header(i);
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        check_image(hdr, slide);
    }
    _dyld_register_func_for_add_image(on_image_added);
}

#import <Foundation/Foundation.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const uintptr_t kInitOffset = 0x01b71518;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_logged_target = 0;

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

static void check_image(const struct mach_header *mh, intptr_t slide) {
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        if (_dyld_get_image_header(i) == mh) {
            const char *name = _dyld_get_image_name(i);
            if (name != NULL && strstr(name, "UnityFramework") != NULL) {
                uintptr_t base = (uintptr_t)mh + (uintptr_t)slide;
                uintptr_t target = base + kInitOffset;
                pthread_mutex_lock(&g_lock);
                if (!g_logged_target) {
                    g_logged_target = 1;
                    pthread_mutex_unlock(&g_lock);
                    char line[512];
                    snprintf(line, sizeof(line),
                             "FOUND | img=%s | base=0x%lx | target(0x01b71518)=0x%lx\n",
                             name, (unsigned long)base, (unsigned long)target);
                    append_log(line);
                } else {
                    pthread_mutex_unlock(&g_lock);
                }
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
        const char *name = _dyld_get_image_name(i);
        if (name != NULL && strstr(name, "Unity") != NULL) {
            char info[512];
            snprintf(info, sizeof(info), "INIT_IMG | %s | base=0x%lx\n",
                     name, (unsigned long)((uintptr_t)hdr + (uintptr_t)slide));
            append_log(info);
        }
        check_image(hdr, slide);
    }
    dyld_register_func_for_add_image(on_image_added);
}

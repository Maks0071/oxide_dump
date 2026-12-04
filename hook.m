#import <Foundation/Foundation.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const uintptr_t kInitOffset = 0x01b71518;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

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

static uintptr_t get_unity_framework_base(void) {
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name != NULL && strstr(name, "UnityFramework") != NULL) {
            const struct mach_header *hdr = _dyld_get_image_header(i);
            intptr_t slide = _dyld_get_image_vmaddr_slide(i);
            return (uintptr_t)hdr + (uintptr_t)slide;
        }
    }
    return 0;
}

__attribute__((constructor))
static void dylib_entry(void) {
    uintptr_t base = get_unity_framework_base();
    uintptr_t target = (base != 0) ? (base + kInitOffset) : 0;
    char line[256];
    snprintf(line, sizeof(line), "LOADED | UnityFramework base=0x%lx | target(0x01b71518)=0x%lx\n",
             (unsigned long)base, (unsigned long)target);
    append_log(line);
}
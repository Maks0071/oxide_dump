#import <Foundation/Foundation.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_dumped_images = 0;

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

static void dump_loaded_images(void) {
    uint32_t count = _dyld_image_count();
    char hdr[160];
    snprintf(hdr, sizeof(hdr), "IMAGES_SCAN | count=%u\n", count);
    append_log(hdr);

    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        const struct mach_header *mh = _dyld_get_image_header(i);
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        if (name == NULL || mh == NULL) continue;

        if (strstr(name, "/OXIDE.app/") != NULL ||
            strstr(name, "UnityFramework") != NULL ||
            strstr(name, "libloader") != NULL ||
            strstr(name, "hook.dylib") != NULL) {
            char line[640];
            snprintf(line, sizeof(line), "  IMG[%u] | base=0x%lx | slide=0x%lx | %s\n",
                     i, (unsigned long)mh, (unsigned long)slide, name);
            append_log(line);
        }
    }
}

static void on_image_added(const struct mach_header *mh, intptr_t slide) {
    (void)slide;
    const char *name = NULL;
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        if (_dyld_get_image_header(i) == mh) {
            name = _dyld_get_image_name(i);
            break;
        }
    }
    if (name != NULL && (strstr(name, "UnityFramework") != NULL || strstr(name, "libloader") != NULL)) {
        char line[560];
        snprintf(line, sizeof(line), "ADD_IMAGE | base=0x%lx | %s\n", (unsigned long)mh, name);
        append_log(line);
    }
}

__attribute__((constructor))
static void dylib_entry(void) {
    append_log("DYLIB_CONSTRUCTOR_START\n");
    pthread_mutex_lock(&g_lock);
    if (!g_dumped_images) {
        g_dumped_images = 1;
        pthread_mutex_unlock(&g_lock);
        dump_loaded_images();
    } else {
        pthread_mutex_unlock(&g_lock);
    }
    _dyld_register_func_for_add_image(on_image_added);
}

#import <Foundation/Foundation.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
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

                    uint32_t opcode = 0;
                    int readable = is_readable_addr(target, sizeof(opcode));
                    if (readable) {
                        memcpy(&opcode, (const void *)target, sizeof(opcode));
                    }

                    char line[600];
                    snprintf(line, sizeof(line),
                             "FOUND | base=0x%lx | target=0x%lx | readable=%d | insn=0x%08x\n",
                             (unsigned long)base,
                             (unsigned long)target,
                             readable,
                             opcode);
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
        check_image(hdr, slide);
    }
    _dyld_register_func_for_add_image(on_image_added);
}

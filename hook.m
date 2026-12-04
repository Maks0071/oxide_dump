#import <Foundation/Foundation.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const uintptr_t kInitOffset = 0x01b71518;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_dumped_once = 0;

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

static void inspect_unity(const struct mach_header_64 *mh, intptr_t slide, const char *name) {
    uintptr_t text_base = (uintptr_t)mh;
    uintptr_t target = text_base + kInitOffset;

    uintptr_t text_start = 0;
    uintptr_t text_end = 0;

    const uint8_t *cursor = (const uint8_t *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *cmd = (const struct load_command *)cursor;
        if (cmd->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)cursor;
            if (strcmp(seg->segname, "__TEXT") == 0) {
                text_start = (uintptr_t)seg->vmaddr + (uintptr_t)slide;
                text_end = text_start + (uintptr_t)seg->vmsize;
            }
        }
        cursor += cmd->cmdsize;
    }

    int in_text = (text_start != 0 && target >= text_start && target < text_end) ? 1 : 0;

    char line[640];
    snprintf(line, sizeof(line),
             "REAL_BASE | img=%s | mh=0x%lx | slide=0x%lx | target=0x%lx | in_text=%d (0x%lx..0x%lx)\n",
             name,
             (unsigned long)text_base,
             (unsigned long)slide,
             (unsigned long)target,
             in_text,
             (unsigned long)text_start,
             (unsigned long)text_end);
    append_log(line);

    uintptr_t start = target - 0x08;
    const size_t word_count = 8; // 32 bytes: -8 .. +20
    if (is_readable_addr(start, word_count * sizeof(uint32_t))) {
        uint32_t words[8];
        memcpy(words, (const void *)start, sizeof(words));
        char insn_buf[256];
        size_t pos = 0;
        for (size_t i = 0; i < word_count && pos + 14 < sizeof(insn_buf); i++) {
            intptr_t rel = (intptr_t)(start + i * 4) - (intptr_t)target;
            pos += (size_t)snprintf(insn_buf + pos, sizeof(insn_buf) - pos,
                                    "%+ld:0x%08x ", (long)rel, words[i]);
        }
        char out[400];
        snprintf(out, sizeof(out), "REAL_INSN | target=0x%lx | %s\n",
                 (unsigned long)target, insn_buf);
        append_log(out);
    }
}

static void check_image(const struct mach_header *mh, intptr_t slide) {
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        if (_dyld_get_image_header(i) == mh) {
            const char *name = _dyld_get_image_name(i);
            if (name != NULL && strstr(name, "UnityFramework") != NULL && mh->magic == MH_MAGIC_64) {
                pthread_mutex_lock(&g_lock);
                if (!g_dumped_once) {
                    g_dumped_once = 1;
                    pthread_mutex_unlock(&g_lock);
                    inspect_unity((const struct mach_header_64 *)mh, slide, name);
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

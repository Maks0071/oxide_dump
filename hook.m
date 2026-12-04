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
static int g_dumped_segs = 0;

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

static void log_segments(const struct mach_header_64 *mh, intptr_t slide, const char *name) {
    uintptr_t base = (uintptr_t)mh + (uintptr_t)slide;
    uintptr_t target = base + kInitOffset;

    char hdr_line[512];
    snprintf(hdr_line, sizeof(hdr_line),
             "UNITY_SEG_SCAN | img=%s | base=0x%lx | slide=0x%lx | target=0x%lx\n",
             name, (unsigned long)base, (unsigned long)slide, (unsigned long)target);
    append_log(hdr_line);

    const uint8_t *cursor = (const uint8_t *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *cmd = (const struct load_command *)cursor;
        if (cmd->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)cursor;
            uintptr_t seg_start = (uintptr_t)seg->vmaddr + (uintptr_t)slide;
            uintptr_t seg_end = seg_start + (uintptr_t)seg->vmsize;
            int hit = (target >= seg_start && target < seg_end) ? 1 : 0;

            char seg_line[320];
            snprintf(seg_line, sizeof(seg_line),
                     "  SEG | %-16s | start=0x%lx | end=0x%lx | fileoff=0x%llx | hit=%d\n",
                     seg->segname,
                     (unsigned long)seg_start,
                     (unsigned long)seg_end,
                     (unsigned long long)seg->fileoff,
                     hit);
            append_log(seg_line);
        }
        cursor += cmd->cmdsize;
    }
}

static void check_image(const struct mach_header *mh, intptr_t slide) {
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        if (_dyld_get_image_header(i) == mh) {
            const char *name = _dyld_get_image_name(i);
            if (name != NULL && strstr(name, "UnityFramework") != NULL && mh->magic == MH_MAGIC_64) {
                pthread_mutex_lock(&g_lock);
                if (!g_dumped_segs) {
                    g_dumped_segs = 1;
                    pthread_mutex_unlock(&g_lock);
                    log_segments((const struct mach_header_64 *)mh, slide, name);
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

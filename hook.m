#import <Foundation/Foundation.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>

static inline uintptr_t strip_pac(uintptr_t addr) {
#if defined(__arm64e__) || defined(__aarch64__)
    return addr & 0x0000007fffffffffull;
#else
    return addr;
#endif
}

static uintptr_t get_module_base(const char *part_name) {
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, part_name) != NULL) {
            const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(i);
            return (uintptr_t)mh;
        }
    }
    return 0;
}

static void write_bt_file(const char *text) {
    NSString *tmpPath = [NSTemporaryDirectory() stringByAppendingPathComponent:@"bt_log.txt"];
    FILE *f = fopen([tmpPath UTF8String], "a");
    if (f) {
        fputs(text, f);
        fclose(f);
    }
}

void dump_backtrace_rva(int max_frames) {
    write_bt_file("=== HIT dump_backtrace_rva ===\n");

    uintptr_t base = get_module_base("libloader");
    uintptr_t *fp = (uintptr_t *)__builtin_frame_address(0);
    char buf[256];

    snprintf(buf, sizeof(buf), "base=0x%lx, fp=0x%lx\n", (unsigned long)base, (unsigned long)fp);
    write_bt_file(buf);

    for (int i = 0; i < max_frames; i++) {
        if (!fp || ((uintptr_t)fp & 0x7) != 0 || (uintptr_t)fp < 0x100000000ULL) {
            break;
        }

        uintptr_t prev_fp = fp[0];
        uintptr_t lr = strip_pac(fp[1]);
        if (lr == 0) {
            break;
        }

        if (base != 0 && lr >= base) {
            uintptr_t rva = lr - base;
            snprintf(buf, sizeof(buf), "BT[%02d]: libloader + 0x%lx (abs=0x%lx)\n",
                     i, (unsigned long)rva, (unsigned long)lr);
        } else {
            snprintf(buf, sizeof(buf), "BT[%02d]: abs = 0x%lx\n", i, (unsigned long)lr);
        }
        write_bt_file(buf);

        if (prev_fp <= (uintptr_t)fp) {
            break;
        }
        fp = (uintptr_t *)prev_fp;
    }

    write_bt_file("=== END ===\n\n");
}

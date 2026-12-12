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

static uintptr_t get_libloader_base(void) {
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, "libloader") != NULL) {
            const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(i);
            return (uintptr_t)mh;
        }
    }
    return 0;
}

static void append_bt_line(const char *line) {
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docDir = [paths firstObject];
    if (!docDir) return;
    NSString *filePath = [docDir stringByAppendingPathComponent:@"bt.txt"];
    FILE *f = fopen([filePath UTF8String], "a");
    if (f) {
        fputs(line, f);
        fclose(f);
    }
}

void dump_backtrace_rva(int max_frames) {
    uintptr_t base = get_libloader_base();
    uintptr_t *fp = (uintptr_t *)__builtin_frame_address(0);
    char buf[256];

    snprintf(buf, sizeof(buf), "=== BACKTRACE START (base=0x%lx) ===\n", (unsigned long)base);
    append_bt_line(buf);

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
            snprintf(buf, sizeof(buf), "BT[%02d]: external/abs = 0x%lx\n", i, (unsigned long)lr);
        }
        append_bt_line(buf);

        if (prev_fp <= (uintptr_t)fp) {
            break;
        }
        fp = (uintptr_t *)prev_fp;
    }

    append_bt_line("=== BACKTRACE END ===\n\n");
}

#import <Foundation/Foundation.h>
#import <stdint.h>
#import <stddef.h>
#import <string.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <mach/mach_vm.h>
#import <mach-o/dyld.h>

static BOOL is_readable_ptr(uintptr_t addr, size_t size) {
    if (addr == 0 || size == 0 || (addr & 0x7) != 0) {
        return NO;
    }

    mach_vm_address_t region_addr = (mach_vm_address_t)addr;
    mach_vm_size_t region_size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t info_cnt = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object_name = MACH_PORT_NULL;

    kern_return_t kr = mach_vm_region(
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

static const char *short_image_name(const char *full_path) {
    if (!full_path || *full_path == '\0') {
        return "<unknown>";
    }
    const char *slash = strrchr(full_path, '/');
    return slash ? (slash + 1) : full_path;
}

static uintptr_t image_base_for_addr(uintptr_t addr, const char **out_name) {
    Dl_info info;
    memset(&info, 0, sizeof(info));
    if (dladdr((const void *)addr, &info) != 0 && info.dli_fbase != NULL) {
        if (out_name) {
            *out_name = short_image_name(info.dli_fname);
        }
        return (uintptr_t)info.dli_fbase;
    }
    if (out_name) {
        *out_name = "<unknown>";
    }
    return 0;
}

static void dump_backtrace_x29(const char *tag, int max_frames) {
    if (max_frames <= 0) max_frames = 16;
    if (max_frames > 64) max_frames = 64;

    uintptr_t fp = (uintptr_t)__builtin_frame_address(0);
    NSLog(@"[BT:%s] Start fp=0x%lx", tag ? tag : "trace", (unsigned long)fp);

    for (int i = 0; i < max_frames; i++) {
        if (!is_readable_ptr(fp, sizeof(uintptr_t) * 2)) {
            NSLog(@"[BT:%s]  #%02d stop: unreadable/unaligned fp=0x%lx",
                  tag ? tag : "trace", i, (unsigned long)fp);
            break;
        }

        uintptr_t next_fp = *(const uintptr_t *)(fp + 0x0);
        uintptr_t lr = *(const uintptr_t *)(fp + 0x8);

        if (lr == 0) {
            NSLog(@"[BT:%s]  #%02d lr=0x0 (end)", tag ? tag : "trace", i);
            break;
        }

        uintptr_t call_addr = (lr >= 4) ? (lr - 4) : lr;
        const char *mod_name = NULL;
        uintptr_t base = image_base_for_addr(call_addr, &mod_name);

        if (base != 0 && call_addr >= base) {
            uintptr_t rva = call_addr - base;
            NSLog(@"[BT:%s]  #%02d %s + 0x%lx (lr=0x%lx, fp=0x%lx)",
                  tag ? tag : "trace", i, mod_name, (unsigned long)rva,
                  (unsigned long)lr, (unsigned long)fp);
        } else {
            NSLog(@"[BT:%s]  #%02d %s addr=0x%lx (lr=0x%lx, fp=0x%lx)",
                  tag ? tag : "trace", i, mod_name, (unsigned long)call_addr,
                  (unsigned long)lr, (unsigned long)fp);
        }

        if (next_fp == 0 || next_fp == fp || next_fp <= fp) {
            break;
        }
        fp = next_fp;
    }
}

__attribute__((constructor))
static void on_lsign_dylib_load(void) {
    NSLog(@"[BT] Injected dylib loaded via LSign");
    dump_backtrace_x29("ctor", 16);
}

    // 0x417d1c: cbz x0, LAB_00417e88 (60 0b 00 b4) -> b LAB_00417e88 (5b 00 00 14)
    static const uint8_t kPatchJump[4] = { 0x5b, 0x00, 0x00, 0x14 };
    write_patch_bytes(base + 0x417d1c, kPatchJump, sizeof(kPatchJump));
}

#import <Foundation/Foundation.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <libkern/OSCacheControl.h>

static uintptr_t find_target_base(const char *substr) {
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, substr) != NULL) {
            return (uintptr_t)_dyld_get_image_header(i);
        }
    }
    return 0;
}

static BOOL write_patch_bytes(uintptr_t addr, const uint8_t *bytes, size_t len) {
    if (addr == 0 || !bytes || len == 0) {
        return NO;
    }

    const uintptr_t page_size = 16384; // 16 KB на iOS ARM64
    uintptr_t page_start = addr & ~(page_size - 1);
    uintptr_t page_end = (addr + len + page_size - 1) & ~(page_size - 1);
    vm_size_t protect_size = (vm_size_t)(page_end - page_start);

    kern_return_t kr = vm_protect(
        mach_task_self(),
        (vm_address_t)page_start,
        protect_size,
        FALSE,
        VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY
    );
    if (kr != KERN_SUCCESS) {
        return NO;
    }

    memcpy((void *)addr, bytes, len);
    sys_icache_invalidate((void *)addr, len);

    vm_protect(
        mach_task_self(),
        (vm_address_t)page_start,
        protect_size,
        FALSE,
        VM_PROT_READ | VM_PROT_EXECUTE
    );

    return YES;
}

__attribute__((constructor))
static void init_patch(void) {
    uintptr_t base = find_target_base("libloader");
    if (base == 0) {
        return;
    }

    // 0x417d1c: cbz x0, LAB_00417e88 (60 0b 00 b4) -> b LAB_00417e88 (5b 00 00 14)
    static const uint8_t kPatchJump[4] = { 0x5b, 0x00, 0x00, 0x14 };
    write_patch_bytes(base + 0x417d1c, kPatchJump, sizeof(kPatchJump));
}

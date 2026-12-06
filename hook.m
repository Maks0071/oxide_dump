#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <stdint.h>
#import <stdbool.h>
#import <string.h>

// Підключіть ваш хук-фреймворк, якщо використовується (наприклад Dobby / fishhook / CydiaSubstrate):
// #import "dobby.h"
// static int (*hook_fn)(void *target, void *replace, void **orig) = ...;

static void (*orig_0x418968)(uint64_t x0, uint64_t x1, uint64_t x2, uint64_t x3) = NULL;
static void (*orig_0x41878c)(uint64_t x0, uint64_t x1, uint64_t x2, uint64_t x3) = NULL;

// Замініть на вашу функцію логування у файл/консоль, якщо вона вже є в hook.m
static void oxide_log(const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    char buf[512];
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    NSLog(@"[OXIDE_HOOK] %s", buf);
}

// Шукаємо базову адресу завантаженого image по імені (наприклад, "libloader")
static uintptr_t find_image_base(const char *name_substr) {
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *img_name = _dyld_get_image_name(i);
        if (img_name && strstr(img_name, name_substr) != NULL) {
            const struct mach_header *hdr = _dyld_get_image_header(i);
            intptr_t slide = _dyld_get_image_vmaddr_slide(i);
            return (uintptr_t)hdr + (uintptr_t)slide;
        }
    }
    return 0;
}

// 1) Лише логування на 0x418968 (без mprotect)
static void hooked_0x418968(uint64_t x0, uint64_t x1, uint64_t x2, uint64_t x3) {
    uintptr_t lr = (uintptr_t)__builtin_return_address(0);
    oxide_log("[0x418968] enter lr=0x%lx x0=0x%llx x1=0x%llx x2=0x%llx x3=0x%llx",
              (unsigned long)lr,
              (unsigned long long)x0,
              (unsigned long long)x1,
              (unsigned long long)x2,
              (unsigned long long)x3);

    if (orig_0x418968) {
        orig_0x418968(x0, x1, x2, x3);
    }

    oxide_log("[0x418968] leave");
}

// 2) Відсікаємо виклик FUN_00416f34 через 0x41878c (миттєвий return без виклику оригіналу)
static void hooked_0x41878c(uint64_t x0, uint64_t x1, uint64_t x2, uint64_t x3) {
    uintptr_t lr = (uintptr_t)__builtin_return_address(0);
    oxide_log("[0x41878c] blocked -> ret lr=0x%lx x0=0x%llx x1=0x%llx x2=0x%llx x3=0x%llx",
              (unsigned long)lr,
              (unsigned long long)x0,
              (unsigned long long)x1,
              (unsigned long long)x2,
              (unsigned long long)x3);
    return;
}

static void install_libloader_hooks(void) {
    uintptr_t base = find_image_base("libloader");
    if (!base) {
        oxide_log("libloader not found yet");
        return;
    }

    uintptr_t addr_418968 = base + 0x418968;
    uintptr_t addr_41878c = base + 0x41878c;
    oxide_log("libloader base=0x%lx, 0x418968=0x%lx, 0x41878c=0x%lx",
              (unsigned long)base,
              (unsigned long)addr_418968,
              (unsigned long)addr_41878c);

    // Підставте свій виклик хука, наприклад:
    // DobbyHook((void *)addr_418968, (void *)hooked_0x418968, (void **)&orig_0x418968);
    // DobbyHook((void *)addr_41878c, (void *)hooked_0x41878c, (void **)&orig_0x41878c);
}

__attribute__((constructor))
static void init_oxide_bypass(void) {
    install_libloader_hooks();
}

#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_started = 0;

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

typedef void *(*il2cpp_domain_get_t)(void);
typedef void **(*il2cpp_domain_get_assemblies_t)(void *domain, size_t *size);
typedef void *(*il2cpp_assembly_get_image_t)(void *assembly);
typedef const char *(*il2cpp_image_get_name_t)(void *image);
typedef size_t (*il2cpp_image_get_class_count_t)(void *image);
typedef void *(*il2cpp_image_get_class_t)(void *image, size_t index);
typedef const char *(*il2cpp_class_get_name_t)(void *klass);
typedef const char *(*il2cpp_class_get_namespace_t)(void *klass);

static void *worker_thread(void *arg) {
    (void)arg;
    sleep(4);
    append_log("WORKER_WAKEUP\n");

    void *unity_handle = NULL;
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name != NULL && strstr(name, "UnityFramework") != NULL) {
            unity_handle = dlopen(name, RTLD_NOLOAD);
            break;
        }
    }

    il2cpp_domain_get_t fn_domain_get = (il2cpp_domain_get_t)dlsym(unity_handle ?: RTLD_DEFAULT, "il2cpp_domain_get");
    il2cpp_domain_get_assemblies_t fn_get_assemblies = (il2cpp_domain_get_assemblies_t)dlsym(unity_handle ?: RTLD_DEFAULT, "il2cpp_domain_get_assemblies");
    il2cpp_assembly_get_image_t fn_get_image = (il2cpp_assembly_get_image_t)dlsym(unity_handle ?: RTLD_DEFAULT, "il2cpp_assembly_get_image");
    il2cpp_image_get_name_t fn_image_name = (il2cpp_image_get_name_t)dlsym(unity_handle ?: RTLD_DEFAULT, "il2cpp_image_get_name");
    il2cpp_image_get_class_count_t fn_class_count = (il2cpp_image_get_class_count_t)dlsym(unity_handle ?: RTLD_DEFAULT, "il2cpp_image_get_class_count");
    il2cpp_image_get_class_t fn_get_class = (il2cpp_image_get_class_t)dlsym(unity_handle ?: RTLD_DEFAULT, "il2cpp_image_get_class");
    il2cpp_class_get_name_t fn_class_name = (il2cpp_class_get_name_t)dlsym(unity_handle ?: RTLD_DEFAULT, "il2cpp_class_get_name");
    il2cpp_class_get_namespace_t fn_class_ns = (il2cpp_class_get_namespace_t)dlsym(unity_handle ?: RTLD_DEFAULT, "il2cpp_class_get_namespace");

    char info[512];
    snprintf(info, sizeof(info),
             "IL2CPP_EXPORTS | handle=0x%lx | domain_get=%d | assemblies=%d | class_count=%d | class_name=%d\n",
             (unsigned long)(uintptr_t)unity_handle,
             fn_domain_get != NULL,
             fn_get_assemblies != NULL,
             fn_class_count != NULL,
             fn_class_name != NULL);
    append_log(info);

    if (fn_domain_get && fn_get_assemblies && fn_get_image && fn_image_name && fn_class_count && fn_get_class && fn_class_name) {
        void *domain = fn_domain_get();
        size_t asm_count = 0;
        void **assemblies = fn_get_assemblies(domain, &asm_count);

        char asm_hdr[128];
        snprintf(asm_hdr, sizeof(asm_hdr), "DUMP_START | domain=0x%lx | assemblies=%zu\n",
                 (unsigned long)(uintptr_t)domain, asm_count);
        append_log(asm_hdr);

        for (size_t a = 0; a < asm_count; a++) {
            void *img = fn_get_image(assemblies[a]);
            if (!img) continue;
            const char *iname = fn_image_name(img);
            size_t ccount = fn_class_count(img);

            char img_line[256];
            snprintf(img_line, sizeof(img_line), "ASM | %s | classes=%zu\n", iname ? iname : "?", ccount);
            append_log(img_line);

            if (iname && (strstr(iname, "Assembly-CSharp") != NULL || strstr(iname, "Oxide") != NULL || strstr(iname, "Security") != NULL)) {
                for (size_t c = 0; c < ccount; c++) {
                    void *klass = fn_get_class(img, c);
                    if (!klass) continue;
                    const char *cname = fn_class_name(klass);
                    const char *cns = fn_class_ns ? fn_class_ns(klass) : "";
                    char cline[320];
                    snprintf(cline, sizeof(cline), "  CLASS | %s.%s\n", cns ? cns : "", cname ? cname : "?");
                    append_log(cline);
                }
            }
        }
        append_log("DUMP_FINISHED\n");
    }

    return NULL;
}

__attribute__((constructor))
static void dylib_entry(void) {
    append_log("DYLIB_CONSTRUCTOR_START\n");
    pthread_mutex_lock(&g_lock);
    if (!g_started) {
        g_started = 1;
        pthread_mutex_unlock(&g_lock);
        pthread_t tid;
        pthread_create(&tid, NULL, worker_thread, NULL);
        pthread_detach(tid);
    } else {
        pthread_mutex_unlock(&g_lock);
    }
}

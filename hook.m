#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <pthread.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uintptr_t kAddr_Class_Init          = 0x01b6da60;
static const uintptr_t kAddr_SetupMethods        = 0x01b742a8;
static const uintptr_t kAddr_SetupMethodsWrapper = 0x01b72aa8;
static const uintptr_t kAddr_SetupFields         = 0x01b74ee0;
static const uintptr_t kAddr_SetupFieldsWrapper  = 0x01b7248c;
static const uintptr_t kAddr_SetupFieldsIter     = 0x01b72404;
static const uintptr_t kAddr_GetMethodFromName   = 0x01b72bec;
static const uintptr_t kAddr_FromIl2CppType      = 0x01b71c20;

static FILE *g_logFile = NULL;
static pthread_mutex_t g_logMutex = PTHREAD_MUTEX_INITIALIZER;
static uintptr_t g_unityBase = 0;
static intptr_t  g_unitySlide = 0;
static bool g_loggedUnity = false;

static void openDumpFileIfNeeded(void) {
    if (g_logFile) return;
    NSArray<NSString *> *paths = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docDir = [paths firstObject];
    if (!docDir) return;
    NSString *fullPath = [docDir stringByAppendingPathComponent:@"il2cpp_dump.txt"];
    g_logFile = fopen([fullPath UTF8String], "a");
}

static void logLine(const char *msg) {
    pthread_mutex_lock(&g_logMutex);
    openDumpFileIfNeeded();
    if (g_logFile && msg) {
        fputs(msg, g_logFile);
        fflush(g_logFile);
    }
    pthread_mutex_unlock(&g_logMutex);
}

static bool isUnityImageName(const char *name) {
    if (!name) return false;
    return (strstr(name, "UnityFramework") != NULL);
}

static void onDyldImageAdded(const struct mach_header *mh, intptr_t slide) {
    const char *imgName = NULL;
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; ++i) {
        if (_dyld_get_image_header(i) == mh) {
            imgName = _dyld_get_image_name(i);
            break;
        }
    }

    if (!isUnityImageName(imgName)) return;

    pthread_mutex_lock(&g_logMutex);
    openDumpFileIfNeeded();
    if (!g_loggedUnity) {
        g_loggedUnity = true;
        g_unityBase  = (uintptr_t)mh;
        g_unitySlide = slide;
        uintptr_t target = (uintptr_t)g_unitySlide + kAddr_Class_Init;
        const uint32_t *ins = (const uint32_t *)target;

        if (g_logFile) {
            fprintf(g_logFile,
                    "[INIT] found_UnityFramework=1 img=%s base=0x%llx slide=0x%llx target_ClassInit=0x%llx\n"
                    "[BYTES] w0=0x%08x w1=0x%08x w2=0x%08x w3=0x%08x\n",
                    imgName ? imgName : "unknown",
                    (unsigned long long)g_unityBase,
                    (unsigned long long)g_unitySlide,
                    (unsigned long long)target,
                    ins[0], ins[1], ins[2], ins[3]);
            fflush(g_logFile);
        }
    }
    pthread_mutex_unlock(&g_logMutex);
}

__attribute__((constructor))
static void initDumpHook(void) {
    logLine("[CTOR] registered dyld image callback\n");
    _dyld_register_func_for_add_image(&onDyldImageAdded);
}

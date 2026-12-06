#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <libkern/OSCacheControl.h>
#import <sys/mman.h>
#import <pthread.h>
#include <errno.h>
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

static const uintptr_t kOff_Klass_Name            = 0x10;
static const uintptr_t kOff_Klass_Namespace       = 0x18;
static const uintptr_t kOff_Klass_ValueTypeFlag   = 0x28;
static const uintptr_t kOff_Klass_ElementType     = 0x40;
static const uintptr_t kOff_Klass_NullableClass   = 0x48;
static const uintptr_t kOff_Klass_Parent          = 0x58;
static const uintptr_t kOff_Klass_GenericClass    = 0x60;
static const uintptr_t kOff_Klass_Fields          = 0x88;
static const uintptr_t kOff_Klass_Methods         = 0x98;
static const uintptr_t kOff_Klass_Interfaces      = 0xb0;
static const uintptr_t kOff_Klass_StaticFields    = 0xb8;
static const uintptr_t kOff_Klass_InitError       = 0xd8;
static const uintptr_t kOff_Klass_InitState       = 0xe4;
static const uintptr_t kOff_Klass_Lock            = 0xe8;
static const uintptr_t kOff_Klass_MethodCount     = 0x120;
static const uintptr_t kOff_Klass_FieldCount      = 0x126;
static const uintptr_t kOff_Klass_VtableCount     = 0x12a;
static const uintptr_t kOff_Klass_InterfaceCount  = 0x12e;
static const uintptr_t kOff_Klass_ArrayRankOrFlag = 0x132;
static const uintptr_t kOff_Klass_Flags           = 0x135;
static const uintptr_t kOff_Klass_Vtable          = 0x138;

static const size_t    kSize_FieldInfo        = 0x38;
static const uintptr_t kOff_Field_Name        = 0x00;
static const uintptr_t kOff_Field_Type        = 0x08;
static const uintptr_t kOff_Field_Parent      = 0x10;
static const uintptr_t kOff_Field_Internal18  = 0x18;
static const uintptr_t kOff_Field_Internal20  = 0x20;
static const uintptr_t kOff_Field_Internal28  = 0x28;
static const uintptr_t kOff_Field_Offset      = 0x30;

static const size_t    kSize_MethodInfo       = 0x58;
static const uintptr_t kOff_Method_Ptr        = 0x10;
static const uintptr_t kOff_Method_Name       = 0x18;
static const uintptr_t kOff_Method_Klass      = 0x20;
static const uintptr_t kOff_Method_ReturnType = 0x28;
static const uintptr_t kOff_Method_Params     = 0x30;
static const uintptr_t kOff_Method_Flags      = 0x4c;
static const uintptr_t kOff_Method_ParamCount = 0x52;

static const uintptr_t kOff_Type_AttrsOrCode  = 0x08;
static const uintptr_t kOff_Type_CodeAlt      = 0x0a;
static const uintptr_t kOff_Type_ByRef        = 0x0b;

typedef void (*ClassInitFn)(void *klass);
static ClassInitFn orig_ClassInit = NULL;

static FILE *g_logFile = NULL;
static pthread_mutex_t g_logMutex = PTHREAD_MUTEX_INITIALIZER;
static NSMutableSet<NSString *> *g_dumpedClasses = nil;
static uintptr_t g_unityBase = 0;
static intptr_t  g_unitySlide = 0;
static bool g_hookInstalled = false;
static int  g_hitCount = 0;

static inline bool isValidPtr(const void *p) {
    uintptr_t v = (uintptr_t)p;
    return v >= 0x100000000ULL && v <= 0x00007FFFFFFFFFFFULL;
}

static const char *safeCString(const void *p) {
    if (!isValidPtr(p)) return "";
    const char *s = (const char *)p;
    for (int i = 0; i < 256; ++i) {
        char c = s[i];
        if (c == '\0') return s;
        unsigned char uc = (unsigned char)c;
        if (uc < 0x20 || uc > 0x7E) {
            return "";
        }
    }
    return "";
}

static void openDumpFileIfNeeded(void) {
    if (!g_dumpedClasses) {
        g_dumpedClasses = [NSMutableSet new];
    }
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

static void dumpClassSafe(void *klass) {
    if (!isValidPtr(klass)) return;
    uintptr_t k = (uintptr_t)klass;

    void *namePtr = *(void *const *)(k + kOff_Klass_Name);
    void *nsPtr   = *(void *const *)(k + kOff_Klass_Namespace);
    const char *kName = safeCString(namePtr);
    const char *kNs   = safeCString(nsPtr);
    if (kName[0] == '\0') return;

    NSString *fullClassStr = (kNs[0] != '\0')
        ? [NSString stringWithFormat:@"%s.%s", kNs, kName]
        : [NSString stringWithFormat:@"%s", kName];

    if ([g_dumpedClasses containsObject:fullClassStr]) {
        return;
    }
    [g_dumpedClasses addObject:fullClassStr];

    openDumpFileIfNeeded();
    if (!g_logFile) return;

    uint16_t methodCount = *(const uint16_t *)(k + kOff_Klass_MethodCount);
    uint16_t fieldCount  = *(const uint16_t *)(k + kOff_Klass_FieldCount);
    void *fieldsPtr      = *(void *const *)(k + kOff_Klass_Fields);
    void *methodsPtr     = *(void *const *)(k + kOff_Klass_Methods);

    fprintf(g_logFile, "CLASS: %s (fields=%u, methods=%u)\n",
            [fullClassStr UTF8String], fieldCount, methodCount);

    if (fieldCount > 0 && fieldCount < 2048 && isValidPtr(fieldsPtr)) {
        uintptr_t fBase = (uintptr_t)fieldsPtr;
        for (uint16_t i = 0; i < fieldCount; ++i) {
            uintptr_t fAddr = fBase + (size_t)i * kSize_FieldInfo;
            void *fNamePtr = *(void *const *)(fAddr + kOff_Field_Name);
            const char *fName = safeCString(fNamePtr);
            if (fName[0] != '\0') {
                fprintf(g_logFile, "  [F] %s\n", fName);
            }
        }
    }

    if (methodCount > 0 && methodCount < 2048 && isValidPtr(methodsPtr)) {
        uintptr_t mArr = (uintptr_t)methodsPtr;
        for (uint16_t j = 0; j < methodCount; ++j) {
            void *mPtr = *(void *const *)(mArr + (size_t)j * sizeof(void *));
            if (!isValidPtr(mPtr)) continue;
            uintptr_t m = (uintptr_t)mPtr;
            void *nativeFn = *(void *const *)(m + kOff_Method_Ptr);
            void *mNamePtr = *(void *const *)(m + kOff_Method_Name);
            const char *mName = safeCString(mNamePtr);
            if (mName[0] != '\0') {
                uintptr_t fnAddr = (uintptr_t)nativeFn;
                uintptr_t rva = (fnAddr > g_unityBase) ? (fnAddr - g_unityBase) : 0;
                fprintf(g_logFile, "  [M] %s -> rva=0x%llx\n",
                        mName, (unsigned long long)rva);
            }
        }
    }

    fflush(g_logFile);
}

static void hooked_ClassInit(void *klass) {
    pthread_mutex_lock(&g_logMutex);
    g_hitCount++;
    int currentHit = g_hitCount;
    pthread_mutex_unlock(&g_logMutex);

    if (currentHit <= 5) {
        char buf[160];
        snprintf(buf, sizeof(buf), "[HIT %d] enter klass=%p\n", currentHit, klass);
        logLine(buf);
    }

    if (orig_ClassInit) {
        orig_ClassInit(klass);
    }

    if (currentHit <= 5) {
        char buf[160];
        snprintf(buf, sizeof(buf), "[HIT %d] after orig klass=%p\n", currentHit, klass);
        logLine(buf);
    }

    pthread_mutex_lock(&g_logMutex);
    dumpClassSafe(klass);
    pthread_mutex_unlock(&g_logMutex);
}

static bool installArm64Hook(uintptr_t targetAddr, void *replacement, void **outOrig, int *outErr) {
    if (outErr) *outErr = 0;
    if (!targetAddr || !replacement || !outOrig) return false;

    const size_t patchSize = 16;
    void *trampoline = mmap(NULL, 4096,
                            PROT_READ | PROT_WRITE | PROT_EXEC,
                            MAP_PRIVATE | MAP_ANON, -1, 0);
    if (trampoline == MAP_FAILED) {
        if (outErr) *outErr = errno;
        return false;
    }

    uint8_t *trampBytes = (uint8_t *)trampoline;
    memcpy(trampBytes, (const void *)targetAddr, patchSize);

    uintptr_t resumeAddr = targetAddr + patchSize;
    uint32_t *trampTail = (uint32_t *)(trampBytes + patchSize);
    trampTail[0] = 0x58000050;
    trampTail[1] = 0xD61F0200;
    *(uintptr_t *)(trampTail + 2) = resumeAddr;

    uintptr_t pageStart = targetAddr & ~(uintptr_t)0x3FFF;
    size_t pageLen = (((targetAddr + patchSize) - pageStart) + 0x3FFF) & ~(size_t)0x3FFF;
    if (mprotect((void *)pageStart, pageLen, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        if (outErr) *outErr = errno;
        munmap(trampoline, 4096);
        return false;
    }

    uint32_t *patchWords = (uint32_t *)targetAddr;
    patchWords[0] = 0x58000050;
    patchWords[1] = 0xD61F0200;
    *(uintptr_t *)(patchWords + 2) = (uintptr_t)replacement;

    mprotect((void *)pageStart, pageLen, PROT_READ | PROT_EXEC);
    sys_icache_invalidate((void *)pageStart, pageLen);
    sys_icache_invalidate(trampBytes, 128);

    *outOrig = trampoline;
    return true;
}

static void tryAttachToUnity(const struct mach_header *mh, intptr_t slide, const char *imgName) {
    if (!isUnityImageName(imgName)) return;

    pthread_mutex_lock(&g_logMutex);
    openDumpFileIfNeeded();

    if (g_hookInstalled) {
        pthread_mutex_unlock(&g_logMutex);
        return;
    }

    g_unityBase  = (uintptr_t)mh;
    g_unitySlide = slide;
    uintptr_t target = (uintptr_t)g_unitySlide + kAddr_Class_Init;

    if (g_logFile) {
        fprintf(g_logFile,
                "[INIT] found_UnityFramework=1 img=%s base=0x%llx slide=0x%llx target_ClassInit=0x%llx\n",
                imgName ? imgName : "unknown",
                (unsigned long long)g_unityBase,
                (unsigned long long)g_unitySlide,
                (unsigned long long)target);
        fflush(g_logFile);
    }

    void *origPtr = NULL;
    int hookErr = 0;
    bool ok = installArm64Hook(target, (void *)&hooked_ClassInit, &origPtr, &hookErr);

    if (g_logFile) {
        fprintf(g_logFile, "[HOOK] ok=%d errno=%d (%s) orig=%p\n",
                ok ? 1 : 0, hookErr, strerror(hookErr), origPtr);
        fflush(g_logFile);
    }

    if (ok) {
        orig_ClassInit = (ClassInitFn)origPtr;
        g_hookInstalled = true;
    }

    pthread_mutex_unlock(&g_logMutex);
}

static void onDyldImageAdded(const struct mach_header *mh, intptr_t slide) {
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; ++i) {
        if (_dyld_get_image_header(i) == mh) {
            tryAttachToUnity(mh, slide, _dyld_get_image_name(i));
            return;
        }
    }
    tryAttachToUnity(mh, slide, NULL);
}

__attribute__((constructor))
static void initDumpHook(void) {
    logLine("[CTOR] registered dyld image callback\n");
    _dyld_register_func_for_add_image(&onDyldImageAdded);
}

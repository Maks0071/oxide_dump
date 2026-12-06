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

static inline bool isValidPtr(const void *p) {
    uintptr_t v = (uintptr_t)p;
    return v >= 0x100000000ULL && v <= 0x00007FFFFFFFFFFFULL;
}

static bool readU8(uintptr_t addr, uint8_t *outVal) {
    if (!outVal || !isValidPtr((const void *)addr)) return false;
    *outVal = *(const uint8_t *)addr;
    return true;
}

static bool readU16(uintptr_t addr, uint16_t *outVal) {
    if (!outVal || !isValidPtr((const void *)addr)) return false;
    *outVal = *(const uint16_t *)addr;
    return true;
}

static bool readU32(uintptr_t addr, uint32_t *outVal) {
    if (!outVal || !isValidPtr((const void *)addr)) return false;
    *outVal = *(const uint32_t *)addr;
    return true;
}

static bool readI32(uintptr_t addr, int32_t *outVal) {
    if (!outVal || !isValidPtr((const void *)addr)) return false;
    *outVal = *(const int32_t *)addr;
    return true;
}

static bool readPtr(uintptr_t addr, void **outVal) {
    if (!outVal || !isValidPtr((const void *)addr)) return false;
    *outVal = *(void *const *)addr;
    return true;
}

static const char *safeCString(const void *p) {
    if (!isValidPtr(p)) return "";
    const char *s = (const char *)p;
    for (int i = 0; i < 512; ++i) {
        char c = s[i];
        if (c == '\0') return s;
        unsigned char uc = (unsigned char)c;
        if (uc < 0x20 && uc != '\t' && uc != '\n' && uc != '\r') {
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

static bool isUnityImageName(const char *name) {
    if (!name) return false;
    return (strstr(name, "UnityFramework") != NULL) ||
           (strstr(name, "Unity.framework") != NULL);
}

static void formatTypeInfo(void *typePtr, char *buf, size_t bufSize) {
    if (!isValidPtr(typePtr)) {
        snprintf(buf, bufSize, "null");
        return;
    }
    uintptr_t t = (uintptr_t)typePtr;
    uint32_t raw08 = 0;
    uint8_t codeAlt = 0;
    uint8_t byRef = 0;
    readU32(t + kOff_Type_AttrsOrCode, &raw08);
    readU8(t + kOff_Type_CodeAlt, &codeAlt);
    readU8(t + kOff_Type_ByRef, &byRef);

    uint32_t typeCode = (raw08 >> 16) & 0xff;
    snprintf(buf, bufSize, "type@%p(code=0x%x/alt=0x%x,byref=%u)",
             typePtr, typeCode, codeAlt, byRef);
}

static void dumpClassLocked(void *klass) {
    if (!isValidPtr(klass)) return;
    uintptr_t k = (uintptr_t)klass;

    void *namePtr = NULL;
    void *nsPtr   = NULL;
    readPtr(k + kOff_Klass_Name, &namePtr);
    readPtr(k + kOff_Klass_Namespace, &nsPtr);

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

    void *parentPtr       = NULL;
    void *genericPtr      = NULL;
    void *staticFieldsPtr = NULL;
    void *fieldsPtr       = NULL;
    void *methodsPtr      = NULL;
    void *interfacesPtr   = NULL;
    int32_t valueTypeFlag = 0;
    int32_t initState     = 0;
    uint16_t methodCount  = 0;
    uint16_t fieldCount   = 0;
    uint16_t vtableCount  = 0;
    uint16_t ifaceCount   = 0;
    uint8_t flagsByte     = 0;

    readPtr(k + kOff_Klass_Parent, &parentPtr);
    readPtr(k + kOff_Klass_GenericClass, &genericPtr);
    readPtr(k + kOff_Klass_StaticFields, &staticFieldsPtr);
    readPtr(k + kOff_Klass_Fields, &fieldsPtr);
    readPtr(k + kOff_Klass_Methods, &methodsPtr);
    readPtr(k + kOff_Klass_Interfaces, &interfacesPtr);
    readI32(k + kOff_Klass_ValueTypeFlag, &valueTypeFlag);
    readI32(k + kOff_Klass_InitState, &initState);
    readU16(k + kOff_Klass_MethodCount, &methodCount);
    readU16(k + kOff_Klass_FieldCount, &fieldCount);
    readU16(k + kOff_Klass_VtableCount, &vtableCount);
    readU16(k + kOff_Klass_InterfaceCount, &ifaceCount);
    readU8(k + kOff_Klass_Flags, &flagsByte);

    const char *parentName = "";
    if (isValidPtr(parentPtr)) {
        void *pNamePtr = NULL;
        readPtr((uintptr_t)parentPtr + kOff_Klass_Name, &pNamePtr);
        parentName = safeCString(pNamePtr);
    }

    fprintf(g_logFile,
            "============================================================\n"
            "CLASS: %s\n"
            "  klass=%p | parent=%s (%p) | generic=%p | static_fields=%p\n"
            "  vt_flag=%d | init_state=%d | flags=0x%x | fields=%u | methods=%u | vtable=%u | ifaces=%u (%p)\n",
            [fullClassStr UTF8String],
            klass, parentName, parentPtr, genericPtr, staticFieldsPtr,
            valueTypeFlag, initState, flagsByte,
            fieldCount, methodCount, vtableCount, ifaceCount, interfacesPtr);

    if (fieldCount > 0 && fieldCount < 8192 && isValidPtr(fieldsPtr)) {
        fprintf(g_logFile, "  --- FIELDS (%u) ---\n", fieldCount);
        uintptr_t fBase = (uintptr_t)fieldsPtr;
        for (uint16_t i = 0; i < fieldCount; ++i) {
            uintptr_t fAddr = fBase + (size_t)i * kSize_FieldInfo;
            void *fNamePtr = NULL;
            void *fTypePtr = NULL;
            void *fParentPtr = NULL;
            uint32_t fOffset = 0;

            if (!readPtr(fAddr + kOff_Field_Name, &fNamePtr)) break;
            readPtr(fAddr + kOff_Field_Type, &fTypePtr);
            readPtr(fAddr + kOff_Field_Parent, &fParentPtr);
            readU32(fAddr + kOff_Field_Offset, &fOffset);

            const char *fName = safeCString(fNamePtr);
            if (fName[0] == '\0') continue;

            char typeBuf[128];
            formatTypeInfo(fTypePtr, typeBuf, sizeof(typeBuf));

            fprintf(g_logFile, "    [F:%u] %s | %s | off=+0x%x | parent=%p\n",
                    i, fName, typeBuf, fOffset, fParentPtr);
        }
    }

    if (methodCount > 0 && methodCount < 8192 && isValidPtr(methodsPtr)) {
        fprintf(g_logFile, "  --- METHODS (%u) ---\n", methodCount);
        uintptr_t mArr = (uintptr_t)methodsPtr;
        for (uint16_t j = 0; j < methodCount; ++j) {
            void *mPtr = NULL;
            if (!readPtr(mArr + (size_t)j * sizeof(void *), &mPtr)) continue;
            if (!isValidPtr(mPtr)) continue;

            uintptr_t m = (uintptr_t)mPtr;
            void *nativeFn = NULL;
            void *mNamePtr = NULL;
            void *mRetType = NULL;
            uint16_t mFlags  = 0;
            uint8_t pCount   = 0;

            readPtr(m + kOff_Method_Ptr, &nativeFn);
            readPtr(m + kOff_Method_Name, &mNamePtr);
            readPtr(m + kOff_Method_ReturnType, &mRetType);
            readU16(m + kOff_Method_Flags, &mFlags);
            readU8(m + kOff_Method_ParamCount, &pCount);

            const char *mName = safeCString(mNamePtr);
            if (mName[0] == '\0') continue;

            uintptr_t fnAddr = (uintptr_t)nativeFn;
            uintptr_t rva = 0;
            if (fnAddr != 0 && g_unityBase != 0 && fnAddr >= g_unityBase) {
                rva = fnAddr - g_unityBase;
            }

            char retBuf[128];
            formatTypeInfo(mRetType, retBuf, sizeof(retBuf));

            fprintf(g_logFile, "    [M:%u] %s(params=%u, flags=0x%x) | ret=%s | ptr=%p | ~off=0x%llx\n",
                    j, mName, pCount, mFlags, retBuf, nativeFn,
                    (unsigned long long)rva);
        }
    }

    fprintf(g_logFile, "\n");
    fflush(g_logFile);
}

static void hooked_ClassInit(void *klass) {
    if (orig_ClassInit) {
        orig_ClassInit(klass);
    }

    pthread_mutex_lock(&g_logMutex);
    dumpClassLocked(klass);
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
    pthread_mutex_lock(&g_logMutex);
    openDumpFileIfNeeded();
    if (g_logFile) {
        fprintf(g_logFile, "[CTOR] registered dyld image callback\n");
        fflush(g_logFile);
    }
    pthread_mutex_unlock(&g_logMutex);

    _dyld_register_func_for_add_image(&onDyldImageAdded);
}

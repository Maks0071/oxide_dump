#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <sys/mman.h>
#import <pthread.h>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unordered_set>
#include <string>

namespace {

// ============================================================================
// АДРЕСИ ТА ФУНКЦІЇ З ТАБЛИЦІ (БАЗА UNITYFRAMEWORK)
// ============================================================================
constexpr uintptr_t kAddr_Class_Init          = 0x01b6da60; // Class::Init (void(Il2CppClass*))
constexpr uintptr_t kAddr_SetupMethods        = 0x01b742a8; // SetupMethods
constexpr uintptr_t kAddr_SetupMethodsWrapper = 0x01b72aa8; // SetupMethods потокобезпечний врапер
constexpr uintptr_t kAddr_SetupFields         = 0x01b74ee0; // SetupFields
constexpr uintptr_t kAddr_SetupFieldsWrapper  = 0x01b7248c; // SetupFields врапер
constexpr uintptr_t kAddr_SetupFieldsIter     = 0x01b72404; // Ітератор полів (крок 0x38)
constexpr uintptr_t kAddr_GetMethodFromName   = 0x01b72bec; // GetMethodFromName
constexpr uintptr_t kAddr_FromIl2CppType      = 0x01b71c20; // Class::FromIl2CppType

// ============================================================================
// ЗМІЩЕННЯ СТРУКТУР (ARM64 / IL2CPP)
// ============================================================================
// Il2CppClass
constexpr uintptr_t kOff_Klass_Name            = 0x10; // const char* (8 B)
constexpr uintptr_t kOff_Klass_Namespace       = 0x18; // const char* (8 B)
constexpr uintptr_t kOff_Klass_ValueTypeFlag   = 0x28; // int32_t (4 B)
constexpr uintptr_t kOff_Klass_ElementType     = 0x40; // void* / element/base type (8 B)
constexpr uintptr_t kOff_Klass_NullableClass   = 0x48; // Il2CppClass* (8 B)
constexpr uintptr_t kOff_Klass_Parent          = 0x58; // Il2CppClass* (8 B)
constexpr uintptr_t kOff_Klass_GenericClass    = 0x60; // void* (8 B)
constexpr uintptr_t kOff_Klass_Fields          = 0x88; // FieldInfo* (крок 0x38 B)
constexpr uintptr_t kOff_Klass_Methods         = 0x98; // MethodInfo** (крок 8 B)
constexpr uintptr_t kOff_Klass_Interfaces      = 0xb0; // void* (записи по 0x10 B)
constexpr uintptr_t kOff_Klass_StaticFields    = 0xb8; // void* (8 B)
constexpr uintptr_t kOff_Klass_InitError       = 0xd8; // помилка ініціалізації
constexpr uintptr_t kOff_Klass_InitState       = 0xe4; // int32_t стан ініціалізації
constexpr uintptr_t kOff_Klass_Lock            = 0xe8; // лок
constexpr uintptr_t kOff_Klass_MethodCount     = 0x120; // uint16_t (2 B)
constexpr uintptr_t kOff_Klass_FieldCount      = 0x126; // uint16_t (2 B)
constexpr uintptr_t kOff_Klass_VtableCount     = 0x12a; // uint16_t (2 B)
constexpr uintptr_t kOff_Klass_InterfaceCount  = 0x12e; // uint16_t (2 B)
constexpr uintptr_t kOff_Klass_ArrayRankOrFlag = 0x132; // uint8_t (1 B)
constexpr uintptr_t kOff_Klass_Flags           = 0x135; // uint16_t / uint8_t прапорці
constexpr uintptr_t kOff_Klass_Vtable          = 0x138; // слоти vtable (крок 0x10 B)

// FieldInfo (розмір структури = 0x38 байтів / 7 * 8 B)
constexpr size_t    kSize_FieldInfo        = 0x38;
constexpr uintptr_t kOff_Field_Name        = 0x00; // const char* (8 B)
constexpr uintptr_t kOff_Field_Type        = 0x08; // Il2CppType* (8 B)
constexpr uintptr_t kOff_Field_Parent      = 0x10; // Il2CppClass* (8 B)
constexpr uintptr_t kOff_Field_Internal18  = 0x18; // внутрішні поля 0x18..0x28
constexpr uintptr_t kOff_Field_Internal20  = 0x20;
constexpr uintptr_t kOff_Field_Internal28  = 0x28;
constexpr uintptr_t kOff_Field_Offset      = 0x30; // uint32_t / int32_t (4 B)

// MethodInfo (розмір структури = 0x58 байтів / 11 * 8 B)
constexpr size_t    kSize_MethodInfo       = 0x58;
constexpr uintptr_t kOff_Method_Ptr        = 0x10; // void* нативна функція (8 B)
constexpr uintptr_t kOff_Method_Name       = 0x18; // const char* (8 B)
constexpr uintptr_t kOff_Method_Klass      = 0x20; // Il2CppClass* (8 B)
constexpr uintptr_t kOff_Method_ReturnType = 0x28; // Il2CppType* (8 B)
constexpr uintptr_t kOff_Method_Params     = 0x30; // Il2CppType** (8 B)
constexpr uintptr_t kOff_Method_Flags      = 0x4c; // uint16_t прапорці (2 B)
constexpr uintptr_t kOff_Method_ParamCount = 0x52; // uint8_t кількість параметрів (1 B)

// Il2CppType
constexpr uintptr_t kOff_Type_AttrsOrCode  = 0x08; // uint32_t (>> 0x10 & 0xff)
constexpr uintptr_t kOff_Type_CodeAlt      = 0x0a; // uint8_t / uint16_t
constexpr uintptr_t kOff_Type_ByRef        = 0x0b; // uint8_t

// ============================================================================
// СТАН ТА СИНХРОНІЗАЦІЯ
// ============================================================================
using ClassInitFn = void (*)(void* klass);
static ClassInitFn orig_ClassInit = nullptr;

static FILE* g_logFile = nullptr;
static pthread_mutex_t g_logMutex = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<std::string> g_dumpedClasses;
static uintptr_t g_unityBase = 0;
static intptr_t  g_unitySlide = 0;

static inline bool isValidPtr(const void* p) {
    uintptr_t v = reinterpret_cast<uintptr_t>(p);
    // Стандартний діапазон 64-бітних користувацьких вказівників iOS arm64
    return v >= 0x100000000ULL && v <= 0x00007FFFFFFFFFFFULL;
}

template <typename T>
static bool safeRead(uintptr_t addr, T* outVal) {
    if (!outVal || !isValidPtr(reinterpret_cast<const void*>(addr))) {
        return false;
    }
    *outVal = *reinterpret_cast<const T*>(addr);
    return true;
}

static const char* safeCString(const void* p) {
    if (!isValidPtr(p)) return "";
    const char* s = reinterpret_cast<const char*>(p);
    for (int i = 0; i < 512; ++i) {
        char c = s[i];
        if (c == '\0') return s;
        unsigned char uc = static_cast<unsigned char>(c);
        if (uc < 0x20 && uc != '\t' && uc != '\n' && uc != '\r') {
            return "";
        }
    }
    return "";
}

static void openDumpFileIfNeeded() {
    if (g_logFile) return;
    NSArray<NSString*>* paths = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES);
    NSString* docDir = [paths firstObject];
    if (!docDir) return;
    NSString* fullPath = [docDir stringByAppendingPathComponent:@"il2cpp_dump.txt"];
    g_logFile = fopen([fullPath UTF8String], "a");
}

static bool locateUnityFramework() {
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; ++i) {
        const char* name = _dyld_get_image_name(i);
        if (name && strstr(name, "UnityFramework") != nullptr) {
            const struct mach_header_64* hdr =
                reinterpret_cast<const struct mach_header_64*>(_dyld_get_image_header(i));
            g_unitySlide = _dyld_get_image_vmaddr_slide(i);
            g_unityBase  = reinterpret_cast<uintptr_t>(hdr);
            return true;
        }
    }
    return false;
}

static void formatTypeInfo(void* typePtr, char* buf, size_t bufSize) {
    if (!isValidPtr(typePtr)) {
        snprintf(buf, bufSize, "null");
        return;
    }
    uintptr_t t = reinterpret_cast<uintptr_t>(typePtr);
    uint32_t raw08 = 0;
    uint8_t codeAlt = 0;
    uint8_t byRef = 0;
    safeRead<uint32_t>(t + kOff_Type_AttrsOrCode, &raw08);
    safeRead<uint8_t>(t + kOff_Type_CodeAlt, &codeAlt);
    safeRead<uint8_t>(t + kOff_Type_ByRef, &byRef);

    uint32_t typeCode = (raw08 >> 16) & 0xff;
    snprintf(buf, bufSize, "type@%p(code=0x%x/alt=0x%x,byref=%u)",
             typePtr, typeCode, codeAlt, byRef);
}

static void dumpClassLocked(void* klass) {
    if (!isValidPtr(klass)) return;
    uintptr_t k = reinterpret_cast<uintptr_t>(klass);

    void* namePtr = nullptr;
    void* nsPtr   = nullptr;
    safeRead<void*>(k + kOff_Klass_Name, &namePtr);
    safeRead<void*>(k + kOff_Klass_Namespace, &nsPtr);

    const char* kName = safeCString(namePtr);
    const char* kNs   = safeCString(nsPtr);
    if (kName[0] == '\0') return;

    std::string fullClassName = std::string(kNs) + (kNs[0] ? "." : "") + std::string(kName);
    if (g_dumpedClasses.find(fullClassName) != g_dumpedClasses.end()) {
        return;
    }
    g_dumpedClasses.insert(fullClassName);

    openDumpFileIfNeeded();
    if (!g_logFile) return;

    // Зчитування полів Il2CppClass
    void* parentPtr       = nullptr;
    void* genericPtr      = nullptr;
    void* staticFieldsPtr = nullptr;
    void* fieldsPtr       = nullptr;
    void* methodsPtr      = nullptr;
    void* interfacesPtr   = nullptr;
    int32_t valueTypeFlag = 0;
    int32_t initState     = 0;
    uint16_t methodCount  = 0;
    uint16_t fieldCount   = 0;
    uint16_t vtableCount  = 0;
    uint16_t ifaceCount   = 0;
    uint8_t flagsByte     = 0;

    safeRead<void*>(k + kOff_Klass_Parent, &parentPtr);
    safeRead<void*>(k + kOff_Klass_GenericClass, &genericPtr);
    safeRead<void*>(k + kOff_Klass_StaticFields, &staticFieldsPtr);
    safeRead<void*>(k + kOff_Klass_Fields, &fieldsPtr);
    safeRead<void*>(k + kOff_Klass_Methods, &methodsPtr);
    safeRead<void*>(k + kOff_Klass_Interfaces, &interfacesPtr);
    safeRead<int32_t>(k + kOff_Klass_ValueTypeFlag, &valueTypeFlag);
    safeRead<int32_t>(k + kOff_Klass_InitState, &initState);
    safeRead<uint16_t>(k + kOff_Klass_MethodCount, &methodCount);
    safeRead<uint16_t>(k + kOff_Klass_FieldCount, &fieldCount);
    safeRead<uint16_t>(k + kOff_Klass_VtableCount, &vtableCount);
    safeRead<uint16_t>(k + kOff_Klass_InterfaceCount, &ifaceCount);
    safeRead<uint8_t>(k + kOff_Klass_Flags, &flagsByte);

    const char* parentName = "";
    if (isValidPtr(parentPtr)) {
        void* pNamePtr = nullptr;
        safeRead<void*>(reinterpret_cast<uintptr_t>(parentPtr) + kOff_Klass_Name, &pNamePtr);
        parentName = safeCString(pNamePtr);
    }

    fprintf(g_logFile,
            "============================================================\n"
            "CLASS: %s\n"
            "  klass=%p | parent=%s (%p) | generic=%p | static_fields=%p\n"
            "  vt_flag=%d | init_state=%d | flags=0x%x | fields=%u | methods=%u | vtable=%u | ifaces=%u (%p)\n",
            fullClassName.c_str(),
            klass, parentName, parentPtr, genericPtr, staticFieldsPtr,
            valueTypeFlag, initState, flagsByte,
            fieldCount, methodCount, vtableCount, ifaceCount, interfacesPtr);

    // Поля (FieldInfo, крок 0x38)
    if (fieldCount > 0 && fieldCount < 8192 && isValidPtr(fieldsPtr)) {
        fprintf(g_logFile, "  --- FIELDS (%u) ---\n", fieldCount);
        uintptr_t fBase = reinterpret_cast<uintptr_t>(fieldsPtr);
        for (uint16_t i = 0; i < fieldCount; ++i) {
            uintptr_t fAddr = fBase + static_cast<size_t>(i) * kSize_FieldInfo;
            void* fNamePtr = nullptr;
            void* fTypePtr = nullptr;
            void* fParentPtr = nullptr;
            uint32_t fOffset = 0;

            if (!safeRead<void*>(fAddr + kOff_Field_Name, &fNamePtr)) break;
            safeRead<void*>(fAddr + kOff_Field_Type, &fTypePtr);
            safeRead<void*>(fAddr + kOff_Field_Parent, &fParentPtr);
            safeRead<uint32_t>(fAddr + kOff_Field_Offset, &fOffset);

            const char* fName = safeCString(fNamePtr);
            if (fName[0] == '\0') continue;

            char typeBuf[128];
            formatTypeInfo(fTypePtr, typeBuf, sizeof(typeBuf));

            fprintf(g_logFile, "    [F:%u] %s | %s | off=+0x%x | parent=%p\n",
                    i, fName, typeBuf, fOffset, fParentPtr);
        }
    }

    // Методи (MethodInfo**, кожен елемент 0x58 байтів)
    if (methodCount > 0 && methodCount < 8192 && isValidPtr(methodsPtr)) {
        fprintf(g_logFile, "  --- METHODS (%u) ---\n", methodCount);
        uintptr_t mArr = reinterpret_cast<uintptr_t>(methodsPtr);
        for (uint16_t j = 0; j < methodCount; ++j) {
            void* mPtr = nullptr;
            if (!safeRead<void*>(mArr + static_cast<size_t>(j) * sizeof(void*), &mPtr)) continue;
            if (!isValidPtr(mPtr)) continue;

            uintptr_t m = reinterpret_cast<uintptr_t>(mPtr);
            void* nativeFn = nullptr;
            void* mNamePtr = nullptr;
            void* mRetType = nullptr;
            uint16_t mFlags  = 0;
            uint8_t pCount   = 0;

            safeRead<void*>(m + kOff_Method_Ptr, &nativeFn);
            safeRead<void*>(m + kOff_Method_Name, &mNamePtr);
            safeRead<void*>(m + kOff_Method_ReturnType, &mRetType);
            safeRead<uint16_t>(m + kOff_Method_Flags, &mFlags);
            safeRead<uint8_t>(m + kOff_Method_ParamCount, &pCount);

            const char* mName = safeCString(mNamePtr);
            if (mName[0] == '\0') continue;

            uintptr_t fnAddr = reinterpret_cast<uintptr_t>(nativeFn);
            uintptr_t rva = 0;
            if (fnAddr != 0 && g_unityBase != 0) {
                // Орієнтовний зсув відносно бази UnityFramework у пам'яті
                rva = (fnAddr >= g_unityBase) ? (fnAddr - g_unityBase) : 0;
            }

            char retBuf[128];
            formatTypeInfo(mRetType, retBuf, sizeof(retBuf));

            fprintf(g_logFile, "    [M:%u] %s(params=%u, flags=0x%x) | ret=%s | ptr=%p | ~off=0x%llx\n",
                    j, mName, pCount, mFlags, retBuf, nativeFn,
                    static_cast<unsigned long long>(rva));
        }
    }

    fprintf(g_logFile, "\n");
    fflush(g_logFile);
}

static void hooked_ClassInit(void* klass) {
    if (orig_ClassInit) {
        orig_ClassInit(klass);
    }

    pthread_mutex_lock(&g_logMutex);
    dumpClassLocked(klass);
    pthread_mutex_unlock(&g_logMutex);
}

static bool installArm64Hook(uintptr_t targetAddr, void* replacement, void** outOrig) {
    if (!targetAddr || !replacement || !outOrig) return false;

    const size_t patchSize = 16; // 4 інструкції arm64 по 4 байти
    void* trampoline = mmap(nullptr, 4096,
                            PROT_READ | PROT_WRITE | PROT_EXEC,
                            MAP_PRIVATE | MAP_ANON, -1, 0);
    if (trampoline == MAP_FAILED) return false;

    uint8_t* trampBytes = reinterpret_cast<uint8_t*>(trampoline);
    memcpy(trampBytes, reinterpret_cast<const void*>(targetAddr), patchSize);

    uintptr_t resumeAddr = targetAddr + patchSize;
    uint32_t* trampTail = reinterpret_cast<uint32_t*>(trampBytes + patchSize);
    trampTail[0] = 0x58000050; // LDR X16, #8
    trampTail[1] = 0xD61F0200; // BR X16
    *reinterpret_cast<uintptr_t*>(trampTail + 2) = resumeAddr;

    uintptr_t pageStart = targetAddr & ~static_cast<uintptr_t>(0x3FFF);
    size_t pageLen = (((targetAddr + patchSize) - pageStart) + 0x3FFF) & ~static_cast<size_t>(0x3FFF);
    if (mprotect(reinterpret_cast<void*>(pageStart), pageLen, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        munmap(trampoline, 4096);
        return false;
    }

    uint32_t* patchWords = reinterpret_cast<uint32_t*>(targetAddr);
    patchWords[0] = 0x58000050; // LDR X16, #8
    patchWords[1] = 0xD61F0200; // BR X16
    *reinterpret_cast<uintptr_t*>(patchWords + 2) = reinterpret_cast<uintptr_t>(replacement);

    mprotect(reinterpret_cast<void*>(pageStart), pageLen, PROT_READ | PROT_EXEC);
    __builtin___clear_cache(reinterpret_cast<char*>(pageStart),
                          reinterpret_cast<char*>(pageStart + pageLen));
    __builtin___clear_cache(reinterpret_cast<char*>(trampBytes),
                          reinterpret_cast<char*>(trampBytes + 128));

    *outOrig = trampoline;
    return true;
}

__attribute__((constructor))
static void initDumpHook() {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
        pthread_mutex_lock(&g_logMutex);
        openDumpFileIfNeeded();
        bool found = locateUnityFramework();
        uintptr_t target = found ? (static_cast<uintptr_t>(g_unitySlide) + kAddr_Class_Init) : 0;

        if (g_logFile) {
            fprintf(g_logFile,
                    "[INIT] found_UnityFramework=%d base=0x%llx slide=0x%llx target_ClassInit=0x%llx\n"
                    "[ADDRS] SetupMethods=0x%llx SetupFields=0x%llx GetMethodFromName=0x%llx FromIl2CppType=0x%llx\n",
                    found ? 1 : 0,
                    static_cast<unsigned long long>(g_unityBase),
                    static_cast<unsigned long long>(g_unitySlide),
                    static_cast<unsigned long long>(target),
                    static_cast<unsigned long long>(kAddr_SetupMethods),
                    static_cast<unsigned long long>(kAddr_SetupFields),
                    static_cast<unsigned long long>(kAddr_GetMethodFromName),
                    static_cast<unsigned long long>(kAddr_FromIl2CppType));
            fflush(g_logFile);
        }
        pthread_mutex_unlock(&g_logMutex);

        if (!found || target == 0) return;

        void* origPtr = nullptr;
        if (!installArm64Hook(target, reinterpret_cast<void*>(&hooked_ClassInit), &origPtr)) {
            pthread_mutex_lock(&g_logMutex);
            if (g_logFile) {
                fprintf(g_logFile, "[ERR] installArm64Hook failed at 0x%llx\n",
                        static_cast<unsigned long long>(target));
                fflush(g_logFile);
            }
            pthread_mutex_unlock(&g_logMutex);
            return;
        }
        orig_ClassInit = reinterpret_cast<ClassInitFn>(origPtr);
    });
}

} // namespace

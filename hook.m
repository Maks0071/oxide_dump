#import <Foundation/Foundation.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <time.h>

static void diagnostic_log(const char *message) {
    @autoreleasepool {
        NSString *directory = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        if (!directory) { NSLog(@"Diagnostics: Documents unavailable"); return; }
        NSString *path = [directory stringByAppendingPathComponent:@"hook_diagnostics.log"];
        FILE *fp = fopen(path.fileSystemRepresentation, "a");
        if (!fp) { NSLog(@"Diagnostics: fopen failed: %s", strerror(errno)); return; }
        if (fprintf(fp, "%lld | %s\n", (long long)time(NULL), message) < 0 || fflush(fp) != 0) {
            NSLog(@"Diagnostics: write failed: %s", strerror(errno));
        }
        if (fclose(fp) != 0) NSLog(@"Diagnostics: close failed: %s", strerror(errno));
    }
}

__attribute__((constructor))
static void dylib_entry(void) {
    diagnostic_log("DYLIB_CONSTRUCTOR_START");
    diagnostic_log("DYLIB_CONSTRUCTOR_END");
}

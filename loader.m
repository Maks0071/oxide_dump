#import <Foundation/Foundation.h>
#include <mach-o/dyld.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <pthread.h>

static FILE *g_log_file = NULL;
static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;

static void append_log(const char *msg) {
    pthread_mutex_lock(&g_log_lock);
    if (!g_log_file) {
        NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
        if ([paths count] > 0) {
            NSString *logPath = [[paths objectAtIndex:0] stringByAppendingPathComponent:@"oxide_custom_loader.log"];
            g_log_file = fopen([logPath UTF8String], "a");
        }
    }
    if (g_log_file) {
        fprintf(g_log_file, "%s\n", msg);
        fflush(g_log_file);
    }
    pthread_mutex_unlock(&g_log_lock);
    NSLog(@"[MY_LOADER] %s", msg);
}

static void on_image_added(const struct mach_header *mh, intptr_t slide) {
    Dl_info info;
    if (dladdr(mh, &info) && info.dli_fname) {
        char buf[512];
        snprintf(buf, sizeof(buf), "image_add base=%p slide=0x%lx path=%s", mh, (long)slide, info.dli_fname);
        append_log(buf);
    }
}

__attribute__((constructor))
static void my_loader_init(void) {
    append_log("constructor start");
    _dyld_register_func_for_add_image(on_image_added);
}

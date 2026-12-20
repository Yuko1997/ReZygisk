#include <assert.h>
#include "../src/probe_history.c"

int main(void) {
    int *metric = NULL;
    char lines[][160] = {
        "1000-2000 rw-p 00000000 00:00 0 [stack:42]",
        "Rss: 8 kB",
        "2000-3000 rw-p 00000000 00:00 0 [stack]",
        "Size: 4 kB", "Rss: 0 kB", "Rss: 88 kB",
        "3000-4000 rw-p 00000000 00:00 0 [anon:dalvik-Pre-zygote-LinearAlloc]",
        "Rss: 4 kB",
        "4000-6000 rw-p 00000000 00:00 0 [anon:dalvik-Pre-zygote-LinearAlloc]",
        "Rss: 8 kB",
        "6000-8000 r--p 00000000 08:01 1 /system/lib64/libandroid_runtime.so",
        "Rss: 4 kB",
        "8000-9000 r--p 00002000 08:01 1 /system/lib64/libandroid_runtime.so",
        "Rss: 4 kB",
    };
    assert(stack_rss == -1 && linear_rss == -1 && runtime_rss == -1);
    for (size_t i = 0; i < sizeof(lines) / sizeof(lines[0]); i++)
        assert(startup_usage(lines[i], &metric));
    assert(stack_rss == 0 && linear_rss == 12);
    assert(runtime_rss == 4 && runtime_kib == 8);
    return 0;
}

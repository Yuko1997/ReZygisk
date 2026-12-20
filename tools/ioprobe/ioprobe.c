#include <android/log.h>
#include <fcntl.h>
#include <unistd.h>

static void read_file(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        buf[0] = 0;
        return;
    }
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) n = 0;
    buf[n] = 0;
    for (ssize_t i = 0; i < n; i++) {
        if (buf[i] == '\n') buf[i] = ' ';
        if (buf[i] == 0) buf[i] = ' ';
    }
}

__attribute__((constructor))
static void ioprobe_init(void) {
    char io[512];
    char cmd[128];
    read_file("/proc/self/io", io, sizeof(io));
    read_file("/proc/self/cmdline", cmd, sizeof(cmd));
    __android_log_print(ANDROID_LOG_INFO, "IOPROBE",
                        "pid=%d uid=%u cmd=%s | %s",
                        (int)getpid(), (unsigned)getuid(), cmd, io);
}

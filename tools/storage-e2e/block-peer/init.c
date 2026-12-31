// PID 1 in a disposable Linux writer. Report a commit only after directory sync.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/timerfd.h>
#include <unistd.h>

static void check(int ok, const char *op) {
    if (!ok) { perror(op); exit(1); }
}

int main(void) {
    check(!mount("devtmpfs", "/dev", "devtmpfs", 0, NULL), "devices");
    check(!mount("proc", "/proc", "proc", 0, NULL), "proc");
    check(!mount("/dev/vda", "/data", "ext4", 0, NULL), "volume");
    check(!chdir("/data"), "chdir");
    int dir = open(".", O_RDONLY | O_DIRECTORY);
    char args[4096], epoch[33], previous[33] = "empty";
    FILE *cmd = fopen("/proc/cmdline", "r");
    check(cmd && fgets(args, sizeof(args), cmd), "cmdline");
    char *option = strstr(args, "rkepoch=");
    check(option && sscanf(option, "rkepoch=%32[0-9a-f]", epoch) == 1 && strlen(epoch) == 32, "epoch");
    unsigned long long seq = 0, ticks, floor;
    option = strstr(args, "rkfloor=");
    check(option && sscanf(option, "rkfloor=%llu", &floor) == 1, "floor");
    FILE *old = fopen("commit", "r");
    if (old) {
        check(fscanf(old, "%32[0-9a-f] %llu", previous, &seq) == 2 && strlen(previous) == 32, "state");
        fclose(old);
    } else check(errno == ENOENT, "read state");
    if (seq < floor || seq == ~0ULL) {
        fprintf(stderr, "refusing stale or exhausted volume sequence\n");
        exit(1);
    }
    printf("RK-RECOVER %s %s %llu\n", epoch, previous, seq);
    int timer = timerfd_create(CLOCK_MONOTONIC, 0);
    struct itimerspec every = { .it_interval.tv_sec = 1, .it_value.tv_sec = 1 };
    check(!timerfd_settime(timer, 0, &every, NULL), "timer");
    for (;;) {
        FILE *out = fopen("next", "w");
        check(out && fprintf(out, "%s %llu\n", epoch, ++seq) > 0, "write");
        check(!fflush(out) && !fsync(fileno(out)) && !fclose(out), "sync");
        check(!rename("next", "commit") && !fsync(dir), "publish");
        printf("RK-COMMIT %s %llu\n", epoch, seq);
        fflush(stdout);
        check(read(timer, &ticks, sizeof(ticks)) == sizeof(ticks), "tick");
    }
}

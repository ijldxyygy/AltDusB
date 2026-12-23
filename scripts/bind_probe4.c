/* Probe: exact replica of ipc::pair + Command::spawn(worker) in altdb domain */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static FILE *out;
static void rep(const char *step, int r) {
    if (r == 0) fprintf(out, "%s: OK\n", step);
    else fprintf(out, "%s: FAIL errno %d (%s)\n", step, errno, strerror(errno));
    fflush(out);
}

int main(int argc, char **argv) {
    int transition = argc < 2;
    out = fopen("/data/adb/altdb/probe.out", "w");
    if (!out) return 2;
    if (transition) {
        int fd = open("/proc/self/attr/current", O_WRONLY);
        if (fd >= 0) { ssize_t n = write(fd, "u:r:altdb:s0", 12); (void)n; close(fd); }
        else fprintf(out, "setcon fail errno %d\n", errno);
    }

    /* current_exe => readlink /proc/self/exe */
    char exebuf[256];
    ssize_t nl = readlink("/proc/self/exe", exebuf, sizeof(exebuf) - 1);
    if (nl >= 0) { exebuf[nl] = 0; fprintf(out, "readlink exe: OK %s\n", exebuf); }
    else rep("readlink /proc/self/exe", -1);

    /* Rust spawn's internal error pipe */
    int pfds[2];
    rep("pipe2 CLOEXEC", pipe2(pfds, O_CLOEXEC));

    /* parent-side Stdio::null() => open /dev/null BEFORE fork */
    int devnull = open("/dev/null", O_RDWR);
    rep("parent open /dev/null", devnull < 0 ? -1 : 0);

    /* ipc::pair: socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC) */
    int sv[2];
    rep("socketpair CLOEXEC", socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv));

    pid_t pid = fork();
    if (pid < 0) { rep("fork", -1); fclose(out); return 1; }
    if (pid == 0) {
        if (dup2(devnull, 0) < 0 || dup2(devnull, 1) < 0 || dup2(devnull, 2) < 0)
            _exit(121);
        if (dup2(sv[1], 3) < 0) _exit(122);
        if (fcntl(3, F_SETFD, 0) < 0) _exit(123);
        if (setpgid(0, 0) < 0) _exit(124);
        char *env[] = {"PATH=/system/bin:/system/xbin:/bin:/usr/bin", NULL};
        char *args[] = {"altdb-test", "worker", NULL};
        execve("/data/adb/altdb/altdb-test", args, env);
        int e = errno;
        dprintf(2, "execve failed errno %d\n", e);
        _exit(99);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    if (WIFEXITED(st))
        fprintf(out, "child exited %d\n", WEXITSTATUS(st));
    else
        fprintf(out, "child killed by %d\n", WTERMSIG(st));
    fclose(out);
    return 0;
}

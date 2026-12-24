
#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <signal.h>

#define STACK_SIZE (1024 * 1024)

int container(void *arg) {
    (void)arg;

    // 1. Give container its own hostname
    if (sethostname("mini-container", 14) == -1) {
        perror("sethostname");
        return 1;
    }

    // 2. Stop mount changes propagating to host
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == -1) {
        perror("mount private");
        return 1;
    }

    // 3. Change into Alpine filesystem
    if (chroot("rootfs") == -1) {
        perror("chroot");
        return 1;
    }

    if (chdir("/") == -1) {
        perror("chdir");
        return 1;
    }

    // 4. Mount container's own /proc
    if (mount("proc", "/proc", "proc", 0, NULL) == -1) {
        perror("mount proc");
        return 1;
    }

    // 5. Launch Alpine shell
    printf("Container PID: %d\n", getpid());
    printf("Starting Alpine shell...\n");
    fflush(stdout);

    char *args[] = {"/bin/sh", NULL};
    execv("/bin/sh", args);

    perror("execv");
    return 1;
}

int main() {
    char *stack = malloc(STACK_SIZE);
    if (!stack) {
        perror("malloc");
        return 1;
    }

    printf("Starting Mini Docker...\n");
    fflush(stdout);

    pid_t pid = clone(
        container,
        stack + STACK_SIZE,
        CLONE_NEWUTS | CLONE_NEWPID | CLONE_NEWNS | SIGCHLD,
        NULL
    );

    if (pid == -1) {
        perror("clone");
        free(stack);
        return 1;
    }

    int status;
    if (waitpid(pid, &status, 0) == -1) {
        perror("waitpid");
        free(stack);
        return 1;
    }

    free(stack);

    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return 1;

    printf("Container stopped.\n");
    return 0;
}

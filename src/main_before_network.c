
#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/mount.h>
#include <signal.h>
#include <string.h>
#include <errno.h>

#define STACK_SIZE (1024 * 1024)
#define CGROUP "/sys/fs/cgroup/minidocker-test/container1"

int sync_pipe[2];

// Write a value into a cgroup control file
int write_cgroup(const char *file, const char *value) {
    char path[256];
    snprintf(path, sizeof(path), "%s/%s", CGROUP, file);

    FILE *fp = fopen(path, "w");
    if (!fp) {
        perror(path);
        return -1;
    }

    if (fprintf(fp, "%s\n", value) < 0) {
        perror("write cgroup");
        fclose(fp);
        return -1;
    }

    if (fclose(fp) != 0) {
        perror("close cgroup");
        return -1;
    }
    return 0;
}

// Code executed by the container process
int container(void *arg) {
    (void)arg;

    close(sync_pipe[1]);

    // Wait for parent to configure cgroup
    char ready;
    if (read(sync_pipe[0], &ready, 1) != 1 ||
        ready != 'G') {
        fprintf(stderr, "Container startup cancelled\n");
        close(sync_pipe[0]);
        return 1;
    }
    close(sync_pipe[0]);

    if (sethostname("mini-container", 14) == -1) {
        perror("sethostname");
        return 1;
    }

    // Prevent mount propagation to host
    if (mount(NULL, "/", NULL,
              MS_REC | MS_PRIVATE, NULL) == -1) {
        perror("mount private");
        return 1;
    }

    // Switch to Alpine root filesystem
    if (chroot("rootfs") == -1) {
        perror("chroot");
        return 1;
    }

    if (chdir("/") == -1) {
        perror("chdir");
        return 1;
    }

    // Mount separate /proc
    if (mount("proc", "/proc", "proc", 0, NULL) == -1) {
        perror("mount proc");
        return 1;
    }

    printf("Container PID: %d\n", getpid());
    printf("Starting Alpine shell...\n");
    fflush(stdout);

    char *args[] = {"/bin/sh", NULL};
    execv("/bin/sh", args);

    perror("execv");
    return 1;
}

int main(void) {
    char *stack = malloc(STACK_SIZE);
    if (!stack) {
        perror("malloc");
        return 1;
    }

    if (pipe(sync_pipe) == -1) {
        perror("pipe");
        free(stack);
        return 1;
    }

    printf("Starting Mini Docker...\n");
    fflush(stdout);

    pid_t pid = clone(
        container,
        stack + STACK_SIZE,
        CLONE_NEWUTS | CLONE_NEWPID |
        CLONE_NEWNS | SIGCHLD,
        NULL
    );

    if (pid == -1) {
        perror("clone");
        close(sync_pipe[0]);
        close(sync_pipe[1]);
        free(stack);
        return 1;
    }

    close(sync_pipe[0]);

    // Configure resource limits
    int ok =
        write_cgroup("memory.max", "104857600") == 0 &&
        write_cgroup("cpu.max", "50000 100000") == 0 &&
        write_cgroup("pids.max", "20") == 0;

    // Assign child to the cgroup
    if (ok) {
        char pid_str[32];
        snprintf(pid_str, sizeof(pid_str), "%d", pid);
        ok = write_cgroup("cgroup.procs", pid_str) == 0;
    }

    if (!ok) {
        fprintf(stderr, "Cgroup setup failed\n");
        close(sync_pipe[1]);
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        free(stack);
        return 1;
    }

    printf("Cgroup limits applied successfully!\n");

    // Release child after cgroup assignment
    char go = 'G';
    if (write(sync_pipe[1], &go, 1) != 1) {
        perror("release child");
        close(sync_pipe[1]);
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        free(stack);
        return 1;
    }
    close(sync_pipe[1]);

    int status;
    if (waitpid(pid, &status, 0) == -1) {
        perror("waitpid");
        free(stack);
        return 1;
    }

    free(stack);

    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "Container exited with an error\n");
        return 1;
    }

    printf("Container stopped.\n");
    return 0;
}

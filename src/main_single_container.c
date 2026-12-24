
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
#include <fcntl.h>
#include <net/if.h>
#include <sys/stat.h>

#define STACK_SIZE (1024 * 1024)
#define CGROUP "/sys/fs/cgroup/minidocker-test/container1"

int sync_pipe[2];

// Execute a Linux command
int run_command(char *const args[]) {
    pid_t pid = fork();

    if (pid == -1) {
        perror("fork");
        return -1;
    }

    if (pid == 0) {
        execvp(args[0], args);
        perror("execvp");
        _exit(127);
    }

    int status;

    if (waitpid(pid, &status, 0) == -1) {
        perror("waitpid");
        return -1;
    }

    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "Command failed: %s\n", args[0]);
        return -1;
    }

    return 0;
}

// Remove virtual network interface if it exists
void cleanup_network(void) {
    // Linux normally removes the veth pair automatically
    // when the container network namespace is destroyed.
    // This check also handles partially completed setup.

    if (if_nametoindex("veth-host") == 0) {
        return;
    }

    char *cleanup[] = {
        "ip", "link", "del", "veth-host", NULL
    };

    // A disappearing interface during shutdown is harmless.
    // Suppress that expected cleanup race.
    pid_t pid = fork();

    if (pid == 0) {
        int fd = open("/dev/null", O_WRONLY);

        if (fd >= 0) {
            dup2(fd, STDERR_FILENO);
            close(fd);
        }

        execvp(cleanup[0], cleanup);
        _exit(127);
    }

    if (pid > 0) {
        int status;
        while (waitpid(pid, &status, 0) == -1 &&
               errno == EINTR) {
        }
    }
}

// Configure virtual container network
int setup_network(pid_t container_pid) {
    char pid_str[32];

    snprintf(pid_str, sizeof(pid_str), "%d", container_pid);

    char *create_veth[] = {
        "ip", "link", "add", "veth-host",
        "type", "veth", "peer", "name", "veth-cont",
        NULL
    };

    char *attach_bridge[] = {
        "ip", "link", "set", "veth-host",
        "master", "mdbr0",
        NULL
    };

    char *move_interface[] = {
        "ip", "link", "set", "veth-cont",
        "netns", pid_str,
        NULL
    };

    char *host_up[] = {
        "ip", "link", "set", "veth-host", "up",
        NULL
    };

    char *loopback_up[] = {
        "nsenter", "-t", pid_str, "-n",
        "ip", "link", "set", "lo", "up",
        NULL
    };

    char *container_ip[] = {
        "nsenter", "-t", pid_str, "-n",
        "ip", "addr", "add", "10.200.1.2/24",
        "dev", "veth-cont",
        NULL
    };

    char *container_up[] = {
        "nsenter", "-t", pid_str, "-n",
        "ip", "link", "set", "veth-cont", "up",
        NULL
    };

    char *default_route[] = {
        "nsenter", "-t", pid_str, "-n",
        "ip", "route", "add", "default",
        "via", "10.200.1.1",
        NULL
    };

    if (run_command(create_veth) != 0 ||
        run_command(attach_bridge) != 0 ||
        run_command(move_interface) != 0 ||
        run_command(host_up) != 0 ||
        run_command(loopback_up) != 0 ||
        run_command(container_ip) != 0 ||
        run_command(container_up) != 0 ||
        run_command(default_route) != 0) {

        fprintf(stderr, "Network setup failed!\n");
        return -1;
    }

    printf("Container network configured successfully!\n");
    return 0;
}

// Write values into cgroup control files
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

// Code executed inside the container
int container(void *arg) {
    (void)arg;

    close(sync_pipe[1]);

    // Wait until parent finishes setup
    char ready;

    if (read(sync_pipe[0], &ready, 1) != 1 ||
        ready != 'G') {

        fprintf(stderr, "Container startup cancelled\n");
        close(sync_pipe[0]);
        return 1;
    }

    close(sync_pipe[0]);

    // Set isolated hostname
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

    // Mount isolated /proc
    if (mount("proc", "/proc", "proc", 0, NULL) == -1) {
        perror("mount proc");
        return 1;
    }

    printf("Container PID: %d\n", getpid());
    printf("Starting Alpine shell...\n");
    fflush(stdout);

    // Start Alpine shell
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

    // Create container with isolated namespaces
    pid_t pid = clone(
        container,
        stack + STACK_SIZE,
        CLONE_NEWUTS |
        CLONE_NEWPID |
        CLONE_NEWNS |
        CLONE_NEWNET |
        SIGCHLD,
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

    // Apply resource limits
    int ok =
        write_cgroup("memory.max", "104857600") == 0 &&
        write_cgroup("cpu.max", "50000 100000") == 0 &&
        write_cgroup("pids.max", "20") == 0;

    // Assign container process to cgroup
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

    // Configure networking before container starts
    if (setup_network(pid) != 0) {

        fprintf(stderr, "Failed to configure container network\n");

        close(sync_pipe[1]);
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);

        cleanup_network();

        free(stack);
        return 1;
    }

    // Allow container to start
    char go = 'G';

    if (write(sync_pipe[1], &go, 1) != 1) {

        perror("release child");

        close(sync_pipe[1]);
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);

        cleanup_network();

        free(stack);
        return 1;
    }

    close(sync_pipe[1]);

    // Wait for container to finish
    int status;

    if (waitpid(pid, &status, 0) == -1) {

        perror("waitpid");

        cleanup_network();

        free(stack);
        return 1;
    }

    free(stack);

    // Clean up virtual network interface
    cleanup_network();

    // Check container exit status
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {

        fprintf(stderr, "Container exited with an error\n");
        return 1;
    }

    printf("Container stopped.\n");

    return 0;
}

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
#include <sys/stat.h>
#include <fcntl.h>
#include <limits.h>

#define STACK_SIZE (1024 * 1024)
#define CGROUP_BASE "/sys/fs/cgroup/minidocker-test"
#define STATE_DIR "/var/lib/minidocker"
#define MAX_ID 20

typedef struct {
    int id;
    pid_t pid;
    int pipefd[2];
    char *stack;
    char name[40], ip[32], cgroup[PATH_MAX];
    char hostif[16], guestif[16];
} Container;

extern int handle_cli(int argc, char **argv);

static int command(char *const args[]) {
    pid_t p = fork();
    if (p < 0) { perror("fork"); return -1; }
    if (p == 0) { execvp(args[0], args); perror(args[0]); _exit(127); }
    int status;
    if (waitpid(p, &status, 0) < 0) { perror("waitpid"); return -1; }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

static int write_control(const char *dir, const char *file, const char *value) {
    char path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/%s", dir, file) >= (int)sizeof(path)) return -1;
    FILE *f = fopen(path, "w");
    if (!f) { perror(path); return -1; }
    int ok = fprintf(f, "%s\n", value) >= 0;
    if (fclose(f) != 0) ok = 0;
    if (!ok) fprintf(stderr, "Cannot write %s\n", path);
    return ok ? 0 : -1;
}

static int child(void *arg) {
    Container *c = arg;
    close(c->pipefd[1]);
    char ready;
    if (read(c->pipefd[0], &ready, 1) != 1 || ready != 'G') return 1;
    close(c->pipefd[0]);
    if (sethostname(c->name, strlen(c->name)) < 0) { perror("sethostname"); return 1; }
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0) { perror("mount private"); return 1; }
    if (chroot("rootfs") < 0 || chdir("/") < 0) { perror("chroot/chdir"); return 1; }
    if (mount("proc", "/proc", "proc", 0, NULL) < 0) { perror("mount proc"); return 1; }
    printf("[%s] namespace PID %d, IP %s\n", c->name, getpid(), c->ip);
    fflush(stdout);
    char *args[] = {"/bin/sleep", "600", NULL};
    execv(args[0], args);
    perror("execv");
    return 1;
}

static int configure_cgroup(Container *c) {
    if (mkdir(CGROUP_BASE, 0755) < 0 && errno != EEXIST) { perror("mkdir base cgroup"); return -1; }
    if (mkdir(c->cgroup, 0755) < 0 && errno != EEXIST) { perror("mkdir cgroup"); return -1; }
    char pid[32];
    snprintf(pid, sizeof(pid), "%ld", (long)c->pid);
    if (write_control(c->cgroup, "memory.max", "104857600") ||
        write_control(c->cgroup, "cpu.max", "50000 100000") ||
        write_control(c->cgroup, "pids.max", "20") ||
        write_control(c->cgroup, "cgroup.procs", pid)) return -1;
    return 0;
}

static int configure_network(Container *c) {
    char pid[32], cidr[40];
    snprintf(pid, sizeof(pid), "%ld", (long)c->pid);
    snprintf(cidr, sizeof(cidr), "%s/24", c->ip);
    char *a[] = {"ip", "link", "add", c->hostif, "type", "veth", "peer", "name", c->guestif, NULL};
    char *b[] = {"ip", "link", "set", c->hostif, "master", "mdbr0", NULL};
    char *d[] = {"ip", "link", "set", c->guestif, "netns", pid, NULL};
    char *e[] = {"ip", "link", "set", c->hostif, "up", NULL};
    char *f[] = {"nsenter", "-t", pid, "-n", "ip", "link", "set", "lo", "up", NULL};
    char *g[] = {"nsenter", "-t", pid, "-n", "ip", "addr", "add", cidr, "dev", c->guestif, NULL};
    char *h[] = {"nsenter", "-t", pid, "-n", "ip", "link", "set", c->guestif, "up", NULL};
    char *i[] = {"nsenter", "-t", pid, "-n", "ip", "route", "add", "default", "via", "10.200.1.1", NULL};
    return command(a) || command(b) || command(d) || command(e) ||
           command(f) || command(g) || command(h) || command(i) ? -1 : 0;
}

static void cleanup(Container *c) {
    if (c->pipefd[0] >= 0) { close(c->pipefd[0]); c->pipefd[0] = -1; }
    if (c->pipefd[1] >= 0) { close(c->pipefd[1]); c->pipefd[1] = -1; }
    if (c->pid > 0) {
        if (kill(c->pid, 0) == 0) kill(c->pid, SIGKILL);
        while (waitpid(c->pid, NULL, 0) < 0 && errno == EINTR) {}
        c->pid = 0;
    }
    if (c->hostif[0]) {
        char *del[] = {"ip", "link", "del", c->hostif, NULL};
        /* An absent interface is normal when startup failed early. */
        command(del);
    }
    if (c->cgroup[0] && rmdir(c->cgroup) < 0 && errno != ENOENT)
        perror("rmdir cgroup");
    free(c->stack);
    c->stack = NULL;
}

static int run_container(int id) {
    Container c = {0};
    c.id = id;
    c.pipefd[0] = c.pipefd[1] = -1;
    snprintf(c.name, sizeof(c.name), "mini-container-%d", id);
    snprintf(c.ip, sizeof(c.ip), "10.200.1.%d", id + 1);
    snprintf(c.hostif, sizeof(c.hostif), "mdh%d", id);
    snprintf(c.guestif, sizeof(c.guestif), "mdc%d", id);
    snprintf(c.cgroup, sizeof(c.cgroup), "%s/container%d", CGROUP_BASE, id);

    char *bridge[] = {"ip", "link", "set", "mdbr0", "up", NULL};
    if (command(bridge) != 0) { fprintf(stderr, "Create/configure mdbr0 first\n"); return 1; }

    char path[PATH_MAX];

int n = snprintf(path, sizeof(path),
                 "%s/cgroup.procs", c.cgroup);

if (n < 0 || (size_t)n >= sizeof(path)) {
    fprintf(stderr, "Cgroup path too long\n");
    return 1;
}
    FILE *f = fopen(path, "r");
    if (f) {
        long existing;
        if (fscanf(f, "%ld", &existing) == 1) {
            fclose(f);
            fprintf(stderr, "Container %d already has processes in its cgroup\n", id);
            return 1;
        }
        fclose(f);
    }

    c.stack = malloc(STACK_SIZE);
    if (!c.stack) { perror("malloc"); return 1; }
    if (pipe(c.pipefd) < 0) { perror("pipe"); cleanup(&c); return 1; }
    c.pid = clone(child, c.stack + STACK_SIZE,
                  CLONE_NEWUTS | CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWNET | SIGCHLD, &c);
    if (c.pid < 0) { perror("clone"); c.pid = 0; cleanup(&c); return 1; }
    close(c.pipefd[0]); c.pipefd[0] = -1;

    if (configure_cgroup(&c) < 0 || configure_network(&c) < 0) {
        fprintf(stderr, "Setup failed for container %d\n", id);
        cleanup(&c);
        return 1;
    }
    printf("Ready: %s (%s), host PID %ld\n", c.name, c.ip, (long)c.pid);
    char go = 'G';
    if (write(c.pipefd[1], &go, 1) != 1) { perror("release child"); cleanup(&c); return 1; }
    close(c.pipefd[1]); c.pipefd[1] = -1;
    int status;
    pid_t w;
    do { w = waitpid(c.pid, &status, 0); } while (w < 0 && errno == EINTR);
    if (w < 0) { perror("waitpid"); cleanup(&c); return 1; }
    c.pid = 0;
    cleanup(&c);
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        printf("Container %d stopped.\n", id);
        return 0;
    }
    fprintf(stderr, "Container %d exited abnormally.\n", id);
    return 1;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "run") != 0) return handle_cli(argc, argv);
    if (argc > 3) { fprintf(stderr, "Usage: sudo ./mydocker run [ID]\n"); return 1; }
    if (argc == 3) {
        char *end;
        errno = 0;
        long id = strtol(argv[2], &end, 10);
        if (errno || end == argv[2] || *end || id < 1 || id > MAX_ID) {
            fprintf(stderr, "ID must be 1..%d\n", MAX_ID);
            return 1;
        }
        return run_container((int)id);
    }
    /* Preserve the original 'run' behavior for the two default containers. */
    int failed = 0;
    for (int id = 1; id <= 2; id++) {
        pid_t p = fork();
        if (p < 0) { perror("fork"); failed = 1; continue; }
        if (p == 0) _exit(run_container(id));
    }
    for (int i = 0; i < 2; i++) {
        int status;
        if (wait(&status) < 0 || !WIFEXITED(status) || WEXITSTATUS(status)) failed = 1;
    }
    return failed;
}

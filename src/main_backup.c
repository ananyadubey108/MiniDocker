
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
#include <sys/stat.h>

#define STACK_SIZE (1024 * 1024)
#define BASE_CGROUP "/sys/fs/cgroup/minidocker-test"
#define N 2

typedef struct {
    int id;
    pid_t pid;
    char *stack;
    int pipefd[2];
    char hostname[32], ip[32], cgroup[256];
    char hostif[16], guestif[16];
} Container;

static Container cs[N];

static int command(char *const argv[]) {
    pid_t p = fork();

    if (p < 0) {
        perror("fork");
        return -1;
    }

    if (p == 0) {
        execvp(argv[0], argv);
        perror(argv[0]);
        _exit(127);
    }

    int s;
    if (waitpid(p, &s, 0) < 0) {
        perror("waitpid");
        return -1;
    }

    return WIFEXITED(s) && WEXITSTATUS(s) == 0 ? 0 : -1;
}

static int write_control(const char *dir,
                         const char *file,
                         const char *value) {
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, file);

    FILE *f = fopen(path, "w");
    if (!f) {
        perror(path);
        return -1;
    }

    int ok = fprintf(f, "%s\n", value) >= 0;

    if (fclose(f) != 0)
        ok = 0;

    if (!ok)
        fprintf(stderr, "Cannot write %s\n", path);

    return ok ? 0 : -1;
}

static int child(void *arg) {
    Container *c = arg;

    close(c->pipefd[1]);

    char b;
    if (read(c->pipefd[0], &b, 1) != 1 || b != 'G')
        return 1;

    close(c->pipefd[0]);

    if (sethostname(c->hostname, strlen(c->hostname)) < 0) {
        perror("sethostname");
        return 1;
    }

    if (mount(NULL, "/", NULL,
              MS_REC | MS_PRIVATE, NULL) < 0) {
        perror("mount private");
        return 1;
    }

    if (chroot("rootfs") < 0 || chdir("/") < 0) {
        perror("chroot/chdir");
        return 1;
    }

    if (mount("proc", "/proc", "proc", 0, NULL) < 0) {
        perror("mount proc");
        return 1;
    }

    printf("[%s] PID %d, IP %s\n",
           c->hostname, getpid(), c->ip);
    fflush(stdout);

    char *args[] = {"/bin/sleep", "600", NULL};
    execv(args[0], args);

    perror("execv");
    return 1;
}

static int configure_cgroup(Container *c) {
    if (mkdir(c->cgroup, 0755) < 0 && errno != EEXIST) {
        perror("mkdir cgroup");
        return -1;
    }

    char p[32];
    snprintf(p, sizeof(p), "%d", c->pid);

    return write_control(c->cgroup, "memory.max", "104857600") ||
           write_control(c->cgroup, "cpu.max", "50000 100000") ||
           write_control(c->cgroup, "pids.max", "20") ||
           write_control(c->cgroup, "cgroup.procs", p) ? -1 : 0;
}

static int configure_network(Container *c) {
    char p[32], cidr[40];

    snprintf(p, sizeof(p), "%d", c->pid);
    snprintf(cidr, sizeof(cidr), "%s/24", c->ip);

    char *a[] = {
        "ip", "link", "add", c->hostif,
        "type", "veth", "peer", "name", c->guestif, NULL
    };

    char *b[] = {
        "ip", "link", "set", c->hostif,
        "master", "mdbr0", NULL
    };

    char *d[] = {
        "ip", "link", "set", c->guestif,
        "netns", p, NULL
    };

    char *e[] = {
        "ip", "link", "set", c->hostif, "up", NULL
    };

    char *f[] = {
        "nsenter", "-t", p, "-n",
        "ip", "link", "set", "lo", "up", NULL
    };

    char *g[] = {
        "nsenter", "-t", p, "-n",
        "ip", "addr", "add", cidr,
        "dev", c->guestif, NULL
    };

    char *h[] = {
        "nsenter", "-t", p, "-n",
        "ip", "link", "set", c->guestif, "up", NULL
    };

    char *i[] = {
        "nsenter", "-t", p, "-n",
        "ip", "route", "add", "default",
        "via", "10.200.1.1", NULL
    };

    return command(a) || command(b) ||
           command(d) || command(e) ||
           command(f) || command(g) ||
           command(h) || command(i) ? -1 : 0;
}

static void cleanup(void) {
    for (int j = 0; j < N; j++) {
        Container *c = &cs[j];

        if (c->pipefd[1] >= 0) {
            close(c->pipefd[1]);
            c->pipefd[1] = -1;
        }

        if (c->pid > 0) {
            kill(c->pid, SIGKILL);
            waitpid(c->pid, NULL, 0);
            c->pid = 0;
        }

        char *del[] = {
            "ip", "link", "del", c->hostif, NULL
        };

        command(del);

        if (c->cgroup[0] && rmdir(c->cgroup) < 0)
            perror("rmdir cgroup");

        free(c->stack);
        c->stack = NULL;
    }
}

int main(int argc, char *argv[]) {
    if (argc > 1) {
        if (strcmp(argv[1], "help") == 0 ||
            strcmp(argv[1], "ps") == 0 ||
            strcmp(argv[1], "exec") == 0 ||
            strcmp(argv[1], "stop") == 0) {

            extern int handle_cli(int, char **);
            return handle_cli(argc, argv);
        }

        if (strcmp(argv[1], "run") != 0) {
            fprintf(stderr, "Unknown command: %s\n", argv[1]);
            return 1;
        }
    }
    setbuf(stdout, NULL);

    printf("Starting MiniDocker (two containers)...\n");

    for (int j = 0; j < N; j++) {
        Container *c = &cs[j];

        c->id = j + 1;
        c->pipefd[0] = c->pipefd[1] = -1;

        snprintf(c->hostname, sizeof(c->hostname),
                 "mini-container-%d", j + 1);

        snprintf(c->ip, sizeof(c->ip),
                 "10.200.1.%d", j + 2);

        snprintf(c->hostif, sizeof(c->hostif),
                 "mdh%d", j + 1);

        snprintf(c->guestif, sizeof(c->guestif),
                 "mdc%d", j + 1);

        snprintf(c->cgroup, sizeof(c->cgroup),
                 "%s/container%d", BASE_CGROUP, j + 1);
    }

    char *bridge[] = {
        "ip", "link", "set", "mdbr0", "up", NULL
    };

    if (command(bridge) != 0) {
        fprintf(stderr, "Create/configure mdbr0 first\n");
        return 1;
    }

    for (int j = 0; j < N; j++) {
        Container *c = &cs[j];

        c->stack = malloc(STACK_SIZE);

        if (!c->stack || pipe(c->pipefd) < 0) {
            perror("malloc/pipe");
            cleanup();
            return 1;
        }

        c->pid = clone(
            child,
            c->stack + STACK_SIZE,
            CLONE_NEWUTS | CLONE_NEWPID |
            CLONE_NEWNS | CLONE_NEWNET | SIGCHLD,
            c
        );

        if (c->pid < 0) {
            perror("clone");
            cleanup();
            return 1;
        }

        close(c->pipefd[0]);
        c->pipefd[0] = -1;

        if (configure_cgroup(c) < 0 ||
            configure_network(c) < 0) {
            fprintf(stderr, "Setup failed for %s\n",
                    c->hostname);
            cleanup();
            return 1;
        }

        printf("Ready: %s (%s), host PID %d\n",
               c->hostname, c->ip, c->pid);
    }

    for (int j = 0; j < N; j++) {
        char go = 'G';

        if (write(cs[j].pipefd[1], &go, 1) != 1) {
            perror("release child");
            cleanup();
            return 1;
        }

        close(cs[j].pipefd[1]);
        cs[j].pipefd[1] = -1;
    }

    printf("Both containers are running for up to 10 minutes.\n");
    printf("Open a SECOND WSL terminal to enter them.\n");

    printf("Use: sudo nsenter -t <HOST_PID> "
           "-m -u -i -n -p -r /bin/sh\n");

    int failed = 0;

    for (int j = 0; j < N; j++) {
        int s;

        if (waitpid(cs[j].pid, &s, 0) < 0) {
            perror("waitpid");
            failed = 1;
        } else if (!WIFEXITED(s) ||
                   WEXITSTATUS(s) != 0) {
            failed = 1;
        }

        cs[j].pid = 0;
    }

    cleanup();

    puts(failed ?
         "One or more containers exited with errors." :
         "Containers stopped.");

    return failed ? 1 : 0;
}

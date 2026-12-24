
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
#include <limits.h>

#define STACK_SIZE (1024 * 1024)
#define MAX_ID 20
#define CGROUP_BASE "/sys/fs/cgroup/minidocker-test"
#define DATA_BASE "/var/lib/minidocker"
#define VOLUME_BASE DATA_BASE "/volumes"
#define LAYER_BASE DATA_BASE "/layers"

typedef struct {
    int id;
    pid_t pid;
    int pipefd[2];
    char *stack;
    char name[40], ip[32], hostif[16], guestif[16];
    char cgroup[PATH_MAX], volume[PATH_MAX];
    char lower[PATH_MAX], upper[PATH_MAX];
    char work[PATH_MAX], merged[PATH_MAX];
    char **app_argv;
} Container;

extern int handle_cli(int, char **);

static volatile sig_atomic_t child_stop = 0;
static volatile sig_atomic_t active_pid = 0;

static void child_signal(int sig) {
    (void)sig;
    child_stop = 1;
}

static void runtime_signal(int sig) {
    if (active_pid > 0)
        kill((pid_t)active_pid,
             sig == SIGINT ? SIGTERM : sig);
}

static int command(char *const args[]) {
    pid_t p = fork();

    if (p < 0) {
        perror("fork");
        return -1;
    }

    if (p == 0) {
        execvp(args[0], args);
        perror(args[0]);
        _exit(127);
    }

    int status;
    pid_t w;

    do {
        w = waitpid(p, &status, 0);
    } while (w < 0 && errno == EINTR);

    if (w < 0) {
        perror("waitpid");
        return -1;
    }

    return WIFEXITED(status) &&
           WEXITSTATUS(status) == 0 ? 0 : -1;
}

static int make_dir(const char *path) {
    if (mkdir(path, 0755) < 0 &&
        errno != EEXIST) {
        perror(path);
        return -1;
    }

    struct stat st;

    if (stat(path, &st) < 0 ||
        !S_ISDIR(st.st_mode)) {
        fprintf(stderr,
                "Not a directory: %s\n", path);
        return -1;
    }

    return 0;
}

static int write_control(const char *dir,
                         const char *file,
                         const char *value) {
    char path[PATH_MAX];

    int n = snprintf(path, sizeof(path),
                     "%s/%s", dir, file);

    if (n < 0 || (size_t)n >= sizeof(path)) {
        fprintf(stderr, "Cgroup path too long\n");
        return -1;
    }

    FILE *f = fopen(path, "w");

    if (!f) {
        perror(path);
        return -1;
    }

    int ok = fprintf(f, "%s\n", value) >= 0;

    if (fclose(f))
        ok = 0;

    return ok ? 0 : -1;
}

static int prepare_layers(Container *c) {
    char dir[PATH_MAX];

    snprintf(dir, sizeof(dir),
             LAYER_BASE "/container%d", c->id);

    return make_dir(DATA_BASE) ||
           make_dir(LAYER_BASE) ||
           make_dir(dir) ||
           make_dir(c->upper) ||
           make_dir(c->work) ||
           make_dir(c->merged) ? -1 : 0;
}

static int mount_rootfs(Container *c) {
    char options[PATH_MAX * 4];

    int n = snprintf(
        options, sizeof(options),
        "lowerdir=%s,upperdir=%s,workdir=%s",
        c->lower, c->upper, c->work
    );

    if (n < 0 || (size_t)n >= sizeof(options)) {
        fprintf(stderr,
                "Overlay options too long\n");
        return -1;
    }

    if (mount("overlay", c->merged,
              "overlay", 0, options) < 0) {
        perror("mount overlay");
        return -1;
    }

    printf("[%s] Private OverlayFS mounted\n",
           c->name);

    return 0;
}

static int mount_volume(Container *c) {
    struct stat st;

    if (stat(c->volume, &st) < 0) {
        if (errno == ENOENT)
            return 0;

        perror("stat volume");
        return -1;
    }

    if (!S_ISDIR(st.st_mode)) {
        fprintf(stderr,
                "Volume is not a directory\n");
        return -1;
    }

    char target[PATH_MAX];

    int n = snprintf(target, sizeof(target),
                     "%s/data", c->merged);

    if (n < 0 || (size_t)n >= sizeof(target))
        return -1;

    if (make_dir(target))
        return -1;

    if (mount(c->volume, target,
              NULL, MS_BIND, NULL) < 0) {
        perror("bind mount volume");
        return -1;
    }

    printf("[%s] Persistent volume at /data\n",
           c->name);

    return 0;
}

static int child(void *arg) {
    Container *c = arg;

    close(c->pipefd[1]);

    char ready;

    if (read(c->pipefd[0], &ready, 1) != 1 ||
        ready != 'G')
        return 1;

    close(c->pipefd[0]);

    if (!c->app_argv) {
        struct sigaction sa = {0};

        sa.sa_handler = child_signal;
        sigemptyset(&sa.sa_mask);

        if (sigaction(SIGTERM, &sa, NULL) ||
            sigaction(SIGINT, &sa, NULL)) {
            perror("sigaction");
            return 1;
        }
    } else {
        struct sigaction sa = {0};

        sa.sa_handler = SIG_DFL;
        sigemptyset(&sa.sa_mask);

        sigaction(SIGTERM, &sa, NULL);
        sigaction(SIGINT, &sa, NULL);
        sigaction(SIGHUP, &sa, NULL);
    }

    if (sethostname(c->name,
                    strlen(c->name)) < 0) {
        perror("sethostname");
        return 1;
    }

    if (mount(NULL, "/", NULL,
              MS_REC | MS_PRIVATE, NULL) < 0) {
        perror("mount private");
        return 1;
    }

    if (mount_rootfs(c) ||
        mount_volume(c))
        return 1;

    if (chroot(c->merged) < 0 ||
        chdir("/") < 0) {
        perror("chroot/chdir");
        return 1;
    }

    if (mount("proc", "/proc",
              "proc", 0, NULL) < 0) {
        perror("mount proc");
        return 1;
    }

    printf("[%s] PID %d, IP %s\n",
           c->name, getpid(), c->ip);

    fflush(stdout);

    if (c->app_argv) {
        printf("[%s] Executing %s\n",
               c->name, c->app_argv[0]);

        fflush(stdout);

        execvp(c->app_argv[0],
               c->app_argv);

        int error = errno;
        errno = error;
        perror("execvp application");

        return error == ENOENT ? 127 : 126;
    }

    puts("Isolated filesystem is ready.");
    puts("Container running until stopped.");

    fflush(stdout);

    while (!child_stop)
        pause();

    printf("[%s] Shutting down.\n",
           c->name);

    fflush(stdout);

    return 0;
}

static int configure_cgroup(Container *c) {
    if (make_dir(CGROUP_BASE) ||
        make_dir(c->cgroup))
        return -1;

    char pid[32];

    snprintf(pid, sizeof(pid),
             "%ld", (long)c->pid);

    return write_control(
               c->cgroup, "memory.max",
               "104857600") ||
           write_control(
               c->cgroup, "cpu.max",
               "50000 100000") ||
           write_control(
               c->cgroup, "pids.max",
               "20") ||
           write_control(
               c->cgroup, "cgroup.procs",
               pid) ? -1 : 0;
}

static int configure_network(Container *c) {
    char pid[32], cidr[40];

    snprintf(pid, sizeof(pid),
             "%ld", (long)c->pid);

    snprintf(cidr, sizeof(cidr),
             "%s/24", c->ip);

    char *a[] = {
        "ip", "link", "add", c->hostif,
        "type", "veth", "peer",
        "name", c->guestif, NULL
    };

    char *b[] = {
        "ip", "link", "set", c->hostif,
        "master", "mdbr0", NULL
    };

    char *d[] = {
        "ip", "link", "set", c->guestif,
        "netns", pid, NULL
    };

    char *e[] = {
        "ip", "link", "set",
        c->hostif, "up", NULL
    };

    char *f[] = {
        "nsenter", "-t", pid, "-n",
        "ip", "link", "set",
        "lo", "up", NULL
    };

    char *g[] = {
        "nsenter", "-t", pid, "-n",
        "ip", "addr", "add", cidr,
        "dev", c->guestif, NULL
    };

    char *h[] = {
        "nsenter", "-t", pid, "-n",
        "ip", "link", "set",
        c->guestif, "up", NULL
    };

    char *i[] = {
        "nsenter", "-t", pid, "-n",
        "ip", "route", "add",
        "default", "via",
        "10.200.1.1", NULL
    };

    return command(a) ||
           command(b) ||
           command(d) ||
           command(e) ||
           command(f) ||
           command(g) ||
           command(h) ||
           command(i) ? -1 : 0;
}

static void cleanup(Container *c) {
    if (c->pipefd[0] >= 0)
        close(c->pipefd[0]);

    if (c->pipefd[1] >= 0)
        close(c->pipefd[1]);

    c->pipefd[0] = -1;
    c->pipefd[1] = -1;

    if (c->pid > 0) {
        kill(c->pid, SIGKILL);

        while (waitpid(c->pid, NULL, 0) < 0 &&
               errno == EINTR) {
        }

        c->pid = 0;
    }

    active_pid = 0;

    if (c->hostif[0]) {
        char *del[] = {
            "ip", "link", "del",
            c->hostif, NULL
        };

        char *check[] = {
            "ip", "link", "show",
            c->hostif, NULL
        };

        if (command(check) == 0)
            command(del);
    }

    if (c->cgroup[0] &&
        rmdir(c->cgroup) < 0 &&
        errno != ENOENT)
        perror("rmdir cgroup");

    free(c->stack);
    c->stack = NULL;
}

static int run_container(int id,
                         char **app_argv) {
    Container c = {0};

    c.id = id;
    c.app_argv = app_argv;

    c.pipefd[0] = -1;
    c.pipefd[1] = -1;

    snprintf(c.name, sizeof(c.name),
             "mini-container-%d", id);

    snprintf(c.ip, sizeof(c.ip),
             "10.200.1.%d", id + 1);

    snprintf(c.hostif, sizeof(c.hostif),
             "mdh%d", id);

    snprintf(c.guestif, sizeof(c.guestif),
             "mdc%d", id);

    snprintf(c.cgroup, sizeof(c.cgroup),
             CGROUP_BASE "/container%d", id);

    snprintf(c.volume, sizeof(c.volume),
             VOLUME_BASE "/container%d", id);

    snprintf(c.upper, sizeof(c.upper),
             LAYER_BASE "/container%d/upper", id);

    snprintf(c.work, sizeof(c.work),
             LAYER_BASE "/container%d/work", id);

    snprintf(c.merged, sizeof(c.merged),
             LAYER_BASE "/container%d/merged", id);

    if (!realpath("rootfs", c.lower)) {
        perror("realpath rootfs");
        return 1;
    }

    if (prepare_layers(&c))
        return 1;

    char *bridge[] = {
        "ip", "link", "set",
        "mdbr0", "up", NULL
    };

    if (command(bridge)) {
        fprintf(stderr,
                "Create/configure mdbr0 first\n");
        return 1;
    }

    char path[PATH_MAX];

    int n = snprintf(
        path, sizeof(path),
        "%s/cgroup.procs", c.cgroup
    );

    if (n < 0 || (size_t)n >= sizeof(path))
        return 1;

    FILE *f = fopen(path, "r");

    if (f) {
        long existing;

        if (fscanf(f, "%ld", &existing) == 1) {
            fclose(f);

            fprintf(stderr,
                    "Container %d already running\n",
                    id);

            return 1;
        }

        fclose(f);
    }

    c.stack = malloc(STACK_SIZE);

    if (!c.stack) {
        perror("malloc");
        return 1;
    }

    if (pipe(c.pipefd) < 0) {
        perror("pipe");
        free(c.stack);
        return 1;
    }

    struct sigaction sa = {0};

    sa.sa_handler = runtime_signal;
    sigemptyset(&sa.sa_mask);

    if (sigaction(SIGTERM, &sa, NULL) ||
        sigaction(SIGINT, &sa, NULL) ||
        sigaction(SIGHUP, &sa, NULL)) {
        perror("sigaction runtime");
        cleanup(&c);
        return 1;
    }

    c.pid = clone(
        child,
        c.stack + STACK_SIZE,
        CLONE_NEWUTS |
        CLONE_NEWPID |
        CLONE_NEWNS |
        CLONE_NEWNET |
        SIGCHLD,
        &c
    );

    if (c.pid < 0) {
        perror("clone");
        c.pid = 0;
        cleanup(&c);
        return 1;
    }

    active_pid = c.pid;

    close(c.pipefd[0]);
    c.pipefd[0] = -1;

    if (configure_cgroup(&c) ||
        configure_network(&c)) {
        fprintf(stderr,
                "Setup failed for container %d\n",
                id);

        cleanup(&c);
        return 1;
    }

    printf("Ready: %s (%s), host PID %ld\n",
           c.name, c.ip, (long)c.pid);

    fflush(stdout);

    char go = 'G';

    if (write(c.pipefd[1], &go, 1) != 1) {
        perror("release child");
        cleanup(&c);
        return 1;
    }

    close(c.pipefd[1]);
    c.pipefd[1] = -1;

    int status;
    pid_t w;

    do {
        w = waitpid(c.pid, &status, 0);
    } while (w < 0 && errno == EINTR);

    if (w < 0) {
        perror("waitpid");
        cleanup(&c);
        return 1;
    }

    c.pid = 0;
    active_pid = 0;

    cleanup(&c);

    if (WIFEXITED(status)) {
        int code = WEXITSTATUS(status);

        if (app_argv) {
            printf(
                "Container %d application "
                "exited with status %d\n",
                id, code
            );
        } else if (code == 0) {
            printf(
                "Container %d stopped cleanly.\n",
                id
            );
        }

        return code;
    }

    if (WIFSIGNALED(status)) {
        int sig = WTERMSIG(status);

        fprintf(stderr,
                "Container %d terminated "
                "by signal %d\n",
                id, sig);

        return 128 + sig;
    }

    return 1;
}

int main(int argc, char **argv) {
    if (argc > 1 &&
        strcmp(argv[1], "run") != 0 &&
        strcmp(argv[1], "run-app") != 0)
        return handle_cli(argc, argv);

    if (argc > 1 &&
        strcmp(argv[1], "run-app") == 0) {

        if (argc < 4) {
            fprintf(stderr,
                    "Usage: sudo ./mydocker "
                    "run-app ID COMMAND [ARGS...]\n");
            return 1;
        }

        char *end;
        errno = 0;

        long id = strtol(argv[2], &end, 10);

        if (errno || end == argv[2] ||
            *end || id < 1 || id > MAX_ID) {
            fprintf(stderr,
                    "ID must be between 1 and %d\n",
                    MAX_ID);
            return 1;
        }

        return run_container(
            (int)id, &argv[3]
        );
    }

    if (argc > 1 &&
        strcmp(argv[1], "run") == 0 &&
        argc == 3) {

        char *end;
        errno = 0;

        long id = strtol(argv[2], &end, 10);

        if (errno || end == argv[2] ||
            *end || id < 1 || id > MAX_ID) {
            fprintf(stderr,
                    "ID must be between 1 and %d\n",
                    MAX_ID);
            return 1;
        }

        return run_container((int)id, NULL);
    }

    if (argc > 2) {
        fprintf(stderr,
                "Usage: sudo ./mydocker run [ID]\n");
        return 1;
    }

    int failed = 0;
    int launched = 0;

    for (int id = 1; id <= 2; id++) {
        pid_t p = fork();

        if (p < 0) {
            perror("fork");
            failed = 1;
            continue;
        }

        if (p == 0)
            _exit(run_container(id, NULL));

        launched++;
    }

    for (int i = 0; i < launched; i++) {
        int status;
        pid_t w;

        do {
            w = wait(&status);
        } while (w < 0 && errno == EINTR);

        if (w < 0 ||
            !WIFEXITED(status) ||
            WEXITSTATUS(status))
            failed = 1;
    }

    return failed;
}

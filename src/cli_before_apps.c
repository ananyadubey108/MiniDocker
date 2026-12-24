
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <ctype.h>
#include <unistd.h>
#include <limits.h>
#include <sys/wait.h>
#include <signal.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>

#define BASE_CGROUP "/minidocker-test"
#define CGROUP_PATH "/sys/fs/cgroup/minidocker-test"
#define STATE_DIR "/var/lib/minidocker"
#define VOLUME_BASE "/var/lib/minidocker/volumes"
#define LOG_DIR "/var/log/minidocker"
#define MAX_ID 20

static int parse_id(const char *s) {
    char *end;
    errno = 0;

    long id = strtol(s, &end, 10);

    if (errno || end == s || *end ||
        id < 1 || id > MAX_ID)
        return -1;

    return (int)id;
}

static void state_path(int id, char *path, size_t size) {
    snprintf(path, size,
             "%s/container%d", STATE_DIR, id);
}

static void log_path(int id, char *path, size_t size) {
    snprintf(path, size,
             "%s/container%d.log", LOG_DIR, id);
}

static void volume_path(int id,
                        char *path, size_t size) {
    snprintf(path, size,
             "%s/container%d", VOLUME_BASE, id);
}

static int registered(int id) {
    char path[PATH_MAX];
    state_path(id, path, sizeof(path));
    return access(path, F_OK) == 0;
}

static int find_container(int id) {
    DIR *dir = opendir("/proc");

    if (!dir) {
        perror("opendir");
        return -1;
    }

    char target[128];

    snprintf(target, sizeof(target),
             "%s/container%d", BASE_CGROUP, id);

    struct dirent *entry;
    int result = -1;

    while ((entry = readdir(dir)) != NULL) {
        if (!isdigit((unsigned char)entry->d_name[0]))
            continue;

        char path[PATH_MAX];

        snprintf(path, sizeof(path),
                 "/proc/%s/cgroup", entry->d_name);

        FILE *fp = fopen(path, "r");

        if (!fp)
            continue;

        char line[512];
        int match = 0;

        while (fgets(line, sizeof(line), fp)) {
            line[strcspn(line, "\n")] = '\0';

            size_t len = strlen(line);
            size_t tlen = strlen(target);

            if (len >= tlen &&
                strcmp(line + len - tlen, target) == 0) {
                match = 1;
                break;
            }
        }

        fclose(fp);

        if (!match)
            continue;

        snprintf(path, sizeof(path),
                 "/proc/%s/status", entry->d_name);

        fp = fopen(path, "r");

        if (!fp)
            continue;

        int nspid = -1;

        while (fgets(line, sizeof(line), fp)) {
            if (strncmp(line, "NSpid:", 6) == 0) {
                char *p = line + 6;

                while (*p) {
                    while (*p &&
                           isspace((unsigned char)*p))
                        p++;

                    if (!isdigit((unsigned char)*p))
                        break;

                    nspid = (int)strtol(p, &p, 10);
                }

                break;
            }
        }

        fclose(fp);

        if (nspid == 1) {
            result = atoi(entry->d_name);
            break;
        }
    }

    closedir(dir);
    return result;
}

void show_help(void) {
    puts("\n===== MINI DOCKER CLI =====");
    puts("  create ID         Register container (1..20)");
    puts("  run [ID]          Run container in foreground");
    puts("  start ID          Start registered container");
    puts("  stop ID           Gracefully stop container");
    puts("  restart ID        Restart container");
    puts("  rm ID             Remove stopped registration");
    puts("  ps                List containers");
    puts("  exec ID           Enter running container");
    puts("  stats             Show resource usage");
    puts("  logs ID           Display container logs");
    puts("  volume-create ID  Create persistent volume");
    puts("  volume-info ID    Show volume location");
    puts("  help              Show available commands");
}

static int create_container(int id) {
    if (mkdir(STATE_DIR, 0755) < 0 &&
        errno != EEXIST) {
        perror("mkdir state");
        return 1;
    }

    char path[PATH_MAX];
    state_path(id, path, sizeof(path));

    int fd = open(path,
                  O_CREAT | O_EXCL | O_WRONLY,
                  0644);

    if (fd < 0) {
        if (errno == EEXIST)
            fprintf(stderr,
                    "Container %d already registered\n",
                    id);
        else
            perror("create");

        return 1;
    }

    close(fd);

    printf("Created container %d "
           "(IP 10.200.1.%d)\n",
           id, id + 1);

    return 0;
}

/* Create persistent storage directory */
static int create_volume(int id) {
    if (!registered(id)) {
        fprintf(stderr,
                "Create container %d first\n", id);
        return 1;
    }

    if (find_container(id) > 0) {
        fprintf(stderr,
                "Stop container %d before creating "
                "its volume\n", id);
        return 1;
    }

    if (mkdir(STATE_DIR, 0755) < 0 &&
        errno != EEXIST) {
        perror("mkdir state");
        return 1;
    }

    if (mkdir(VOLUME_BASE, 0755) < 0 &&
        errno != EEXIST) {
        perror("mkdir volumes");
        return 1;
    }

    char path[PATH_MAX];
    volume_path(id, path, sizeof(path));

    if (mkdir(path, 0755) < 0) {
        if (errno == EEXIST) {
            struct stat st;

            if (stat(path, &st) < 0 ||
                !S_ISDIR(st.st_mode)) {
                fprintf(stderr,
                        "Volume path is not a directory\n");
                return 1;
            }

            printf("Volume for container %d "
                   "already exists.\n", id);
            printf("Host path: %s\n", path);
            return 0;
        }

        perror("mkdir volume");
        return 1;
    }

    printf("Persistent volume created "
           "for container %d.\n", id);
    printf("Host path: %s\n", path);
    printf("Container mount point: /data\n");

    return 0;
}

/* Display volume details */
static int volume_info(int id) {
    char path[PATH_MAX];
    volume_path(id, path, sizeof(path));

    struct stat st;

    if (stat(path, &st) < 0 ||
        !S_ISDIR(st.st_mode)) {
        fprintf(stderr,
                "No persistent volume for "
                "container %d\n", id);
        return 1;
    }

    printf("\n===== CONTAINER %d VOLUME =====\n",
           id);
    printf("Host directory : %s\n", path);
    printf("Container path : /data\n");
    printf("Status         : EXISTS\n");
    printf("Running        : %s\n",
           find_container(id) > 0 ? "YES" : "NO");

    return 0;
}

static int stop_container(int id) {
    int pid = find_container(id);

    if (pid < 0) {
        fprintf(stderr,
                "Container %d is not running\n", id);
        return 1;
    }

    printf("Gracefully stopping container %d "
           "(PID %d)...\n", id, pid);
    fflush(stdout);

    if (kill(pid, SIGTERM) < 0) {
        perror("SIGTERM");
        return 1;
    }

    for (int i = 0; i < 50; i++) {
        usleep(100000);

        if (find_container(id) < 0) {
            printf("Container %d stopped.\n", id);
            return 0;
        }
    }

    fprintf(stderr,
            "Container %d did not stop within "
            "5 seconds. Forcing shutdown.\n", id);

    pid = find_container(id);

    if (pid > 0 &&
        kill(pid, SIGKILL) < 0 &&
        errno != ESRCH) {
        perror("SIGKILL");
        return 1;
    }

    for (int i = 0; i < 30; i++) {
        usleep(100000);

        if (find_container(id) < 0) {
            printf("Container %d force-stopped.\n",
                   id);
            return 0;
        }
    }

    fprintf(stderr,
            "Container %d did not disappear.\n", id);
    return 1;
}

static int start_container(int id) {
    if (!registered(id)) {
        fprintf(stderr,
                "Create container %d first\n", id);
        return 1;
    }

    if (find_container(id) > 0) {
        fprintf(stderr,
                "Container %d already running\n", id);
        return 1;
    }

    pid_t p = fork();

    if (p < 0) {
        perror("fork");
        return 1;
    }

    if (p == 0) {
        if (setsid() < 0)
            _exit(1);

        pid_t q = fork();

        if (q < 0)
            _exit(1);

        if (q > 0)
            _exit(0);

        int input = open("/dev/null", O_RDONLY);

        if (mkdir(LOG_DIR, 0755) < 0 &&
            errno != EEXIST)
            _exit(1);

        char path[PATH_MAX];
        log_path(id, path, sizeof(path));

        int output = open(
            path,
            O_WRONLY | O_CREAT | O_APPEND,
            0644
        );

        if (input < 0 || output < 0)
            _exit(1);

        if (dup2(input, STDIN_FILENO) < 0 ||
            dup2(output, STDOUT_FILENO) < 0 ||
            dup2(output, STDERR_FILENO) < 0)
            _exit(1);

        if (input > 2)
            close(input);

        if (output > 2)
            close(output);

        char number[12];

        snprintf(number, sizeof(number),
                 "%d", id);

        execl("/proc/self/exe", "mydocker",
              "run", number, (char *)NULL);

        perror("execl");
        _exit(127);
    }

    int status;

    if (waitpid(p, &status, 0) < 0 ||
        !WIFEXITED(status) ||
        WEXITSTATUS(status))
        return 1;

    for (int i = 0; i < 50; i++) {
        usleep(100000);

        if (find_container(id) > 0) {
            printf("Container %d started.\n", id);
            return 0;
        }
    }

    fprintf(stderr,
            "Container %d failed to start. "
            "Check its logs.\n", id);

    return 1;
}

static int remove_container(int id) {
    if (!registered(id)) {
        fprintf(stderr,
                "Container %d not registered\n", id);
        return 1;
    }

    if (find_container(id) > 0) {
        fprintf(stderr,
                "Stop container %d before rm\n", id);
        return 1;
    }

    char path[PATH_MAX];
    state_path(id, path, sizeof(path));

    if (unlink(path) < 0) {
        perror("unlink");
        return 1;
    }

    printf("Removed container %d registration.\n",
           id);
    puts("Persistent volume and logs are preserved.");

    return 0;
}

static void list_containers(void) {
    printf("%-15s %-10s %-16s %-12s\n",
           "CONTAINER", "PID", "IP", "STATUS");

    for (int id = 1; id <= MAX_ID; id++) {
        int pid = find_container(id);

        if (pid < 0 && !registered(id))
            continue;

        char name[32], ip[32], pidstr[32];

        snprintf(name, sizeof(name),
                 "container%d", id);

        snprintf(ip, sizeof(ip),
                 "10.200.1.%d", id + 1);

        if (pid > 0)
            snprintf(pidstr, sizeof(pidstr),
                     "%d", pid);
        else
            strcpy(pidstr, "-");

        printf("%-15s %-10s %-16s %-12s\n",
               name, pidstr, ip,
               pid > 0 ? "RUNNING" : "STOPPED");
    }
}

static int exec_container(int id) {
    int pid = find_container(id);

    if (pid < 0) {
        fprintf(stderr,
                "Container %d is not running\n", id);
        return 1;
    }

    char pidstr[32];

    snprintf(pidstr, sizeof(pidstr),
             "%d", pid);

    printf("Entering container %d "
           "(host PID %d)...\n", id, pid);
    fflush(stdout);

    char *args[] = {
        "nsenter", "-t", pidstr,
        "-m", "-u", "-i", "-n", "-p", "-r",
        "/bin/sh", NULL
    };

    execvp("nsenter", args);

    perror("nsenter");
    return 1;
}

static int show_logs(int id) {
    char path[PATH_MAX];
    log_path(id, path, sizeof(path));

    FILE *fp = fopen(path, "r");

    if (!fp) {
        if (errno == ENOENT)
            fprintf(stderr,
                    "No logs for container %d yet.\n",
                    id);
        else
            perror("open logs");

        return 1;
    }

    printf("\n===== CONTAINER %d LOGS =====\n", id);

    char buffer[4096];
    size_t n;

    while ((n = fread(buffer, 1,
                      sizeof(buffer), fp)) > 0) {
        if (fwrite(buffer, 1, n, stdout) != n) {
            perror("write logs");
            fclose(fp);
            return 1;
        }
    }

    if (ferror(fp)) {
        perror("read logs");
        fclose(fp);
        return 1;
    }

    fclose(fp);
    return 0;
}

static unsigned long long read_value(
    int id, const char *file) {

    char path[PATH_MAX];

    snprintf(path, sizeof(path),
             "%s/container%d/%s",
             CGROUP_PATH, id, file);

    FILE *fp = fopen(path, "r");

    if (!fp)
        return 0;

    unsigned long long value = 0;

    if (fscanf(fp, "%llu", &value) != 1)
        value = 0;

    fclose(fp);
    return value;
}

static unsigned long long read_cpu(int id) {
    char path[PATH_MAX];

    snprintf(path, sizeof(path),
             "%s/container%d/cpu.stat",
             CGROUP_PATH, id);

    FILE *fp = fopen(path, "r");

    if (!fp)
        return 0;

    char key[128];
    unsigned long long value, usage = 0;

    while (fscanf(fp, "%127s %llu",
                  key, &value) == 2) {
        if (strcmp(key, "usage_usec") == 0) {
            usage = value;
            break;
        }
    }

    fclose(fp);
    return usage;
}

static void show_stats(void) {
    unsigned long long
        cpu1[MAX_ID + 1] = {0},
        cpu2[MAX_ID + 1] = {0};

    int running[MAX_ID + 1] = {0};

    for (int id = 1; id <= MAX_ID; id++) {
        running[id] = find_container(id) > 0;

        if (running[id])
            cpu1[id] = read_cpu(id);
    }

    usleep(1000000);

    for (int id = 1; id <= MAX_ID; id++) {
        if (running[id])
            cpu2[id] = read_cpu(id);
    }

    puts("\n===== MINI DOCKER STATS =====");

    printf("%-15s %-12s %-15s %-10s\n",
           "CONTAINER", "CPU", "MEMORY", "PIDS");

    for (int id = 1; id <= MAX_ID; id++) {
        if (!running[id] ||
            find_container(id) < 0)
            continue;

        unsigned long long memory =
            read_value(id, "memory.current");

        unsigned long long pids =
            read_value(id, "pids.current");

        double cpu_percent =
            cpu2[id] >= cpu1[id] ?
            (cpu2[id] - cpu1[id]) / 10000.0 : 0.0;

        char name[32], cpu[32], mem[32];

        snprintf(name, sizeof(name),
                 "container%d", id);

        snprintf(cpu, sizeof(cpu),
                 "%.2f%%", cpu_percent);

        snprintf(mem, sizeof(mem),
                 "%.2f MB",
                 memory / (1024.0 * 1024.0));

        printf("%-15s %-12s %-15s %-10llu\n",
               name, cpu, mem, pids);
    }

    puts("CPU measured over approximately "
         "1 second (one-core equivalent).");
}

int handle_cli(int argc, char **argv) {
    if (argc < 2 ||
        strcmp(argv[1], "help") == 0) {
        show_help();
        return 0;
    }

    if (strcmp(argv[1], "ps") == 0) {
        list_containers();
        return 0;
    }

    if (strcmp(argv[1], "stats") == 0) {
        show_stats();
        return 0;
    }

    if (argc != 3) {
        fprintf(stderr,
                "Usage: sudo ./mydocker "
                "<command> <ID>\n");
        return 1;
    }

    int id = parse_id(argv[2]);

    if (id < 0) {
        fprintf(stderr,
                "ID must be between 1 and %d\n",
                MAX_ID);
        return 1;
    }

    if (strcmp(argv[1], "create") == 0)
        return create_container(id);

    if (strcmp(argv[1], "volume-create") == 0)
        return create_volume(id);

    if (strcmp(argv[1], "volume-info") == 0)
        return volume_info(id);

    if (strcmp(argv[1], "start") == 0)
        return start_container(id);

    if (strcmp(argv[1], "stop") == 0)
        return stop_container(id);

    if (strcmp(argv[1], "restart") == 0) {
        if (!registered(id)) {
            fprintf(stderr,
                    "Create container %d first\n",
                    id);
            return 1;
        }

        if (find_container(id) > 0 &&
            stop_container(id))
            return 1;

        usleep(500000);
        return start_container(id);
    }

    if (strcmp(argv[1], "rm") == 0)
        return remove_container(id);

    if (strcmp(argv[1], "exec") == 0)
        return exec_container(id);

    if (strcmp(argv[1], "logs") == 0)
        return show_logs(id);

    fprintf(stderr,
            "Unknown command: %s\n", argv[1]);

    return 1;
}

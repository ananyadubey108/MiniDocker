
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <ctype.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <sys/stat.h>

#define CGROUP_BASE "/sys/fs/cgroup/minidocker-test"
#define CGROUP_NAME "/minidocker-test"
#define DATA_BASE "/var/lib/minidocker"
#define PORT_DIR DATA_BASE "/ports"

static int valid_id(const char *s) {
    char *end;
    errno = 0;

    long id = strtol(s, &end, 10);

    if (errno || end == s || *end != '\0' ||
        id < 1 || id > 20)
        return -1;

    return (int)id;
}

static int find_container(int id) {
    DIR *dir = opendir("/proc");

    if (!dir) {
        perror("/proc");
        return -1;
    }

    char target[128];

    snprintf(target, sizeof(target),
             CGROUP_NAME "/container%d", id);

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

        int namespace_pid = -1;

        while (fgets(line, sizeof(line), fp)) {
            if (strncmp(line, "NSpid:", 6) == 0) {
                char *p = line + 6;
                char *end;
                long last = -1;
                int count = 0;

                while (*p) {
                    errno = 0;
                    long n = strtol(p, &end, 10);

                    if (end == p) {
                        if (!isspace((unsigned char)*p))
                            break;
                        p++;
                        continue;
                    }

                    if (errno)
                        break;

                    last = n;
                    count++;
                    p = end;
                }

                if (count >= 2)
                    namespace_pid = (int)last;

                break;
            }
        }

        fclose(fp);

        if (namespace_pid == 1) {
            result = atoi(entry->d_name);
            break;
        }
    }

    closedir(dir);
    return result;
}

static int read_cgroup_value(int id,
                             const char *filename,
                             char *value,
                             size_t size) {
    char path[PATH_MAX];

    snprintf(path, sizeof(path),
             CGROUP_BASE "/container%d/%s",
             id, filename);

    FILE *fp = fopen(path, "r");

    if (!fp)
        return -1;

    if (!fgets(value, (int)size, fp)) {
        fclose(fp);
        return -1;
    }

    fclose(fp);
    value[strcspn(value, "\n")] = '\0';

    return 0;
}

static int directory_exists(const char *path) {
    struct stat st;

    return stat(path, &st) == 0 &&
           S_ISDIR(st.st_mode);
}

static void show_resource_limits(int id) {
    char value[256];

    printf("\nRESOURCE LIMITS\n");
    printf("----------------------------------------\n");

    if (read_cgroup_value(id, "cpu.max",
                          value, sizeof(value)) == 0) {
        unsigned long long quota, period;

        if (sscanf(value, "%llu %llu",
                   &quota, &period) == 2 &&
            period != 0) {
            printf("CPU Limit        : %.2f%% of one core\n",
                   (double)quota * 100.0 / period);
        } else if (strncmp(value, "max", 3) == 0) {
            printf("CPU Limit        : Unlimited\n");
        } else {
            printf("CPU Limit        : %s\n", value);
        }
    } else {
        printf("CPU Limit        : Not available\n");
    }

    if (read_cgroup_value(id, "memory.max",
                          value, sizeof(value)) == 0) {
        unsigned long long bytes;

        if (sscanf(value, "%llu", &bytes) == 1) {
            printf("Memory Limit     : %.2f MiB\n",
                   bytes / (1024.0 * 1024.0));
        } else {
            printf("Memory Limit     : %s\n", value);
        }
    } else {
        printf("Memory Limit     : Not available\n");
    }

    if (read_cgroup_value(id, "pids.max",
                          value, sizeof(value)) == 0) {
        printf("Process Limit    : %s\n", value);
    } else {
        printf("Process Limit    : Not available\n");
    }

    if (read_cgroup_value(id, "memory.current",
                          value, sizeof(value)) == 0) {
        unsigned long long bytes;

        if (sscanf(value, "%llu", &bytes) == 1) {
            printf("Memory Usage     : %.2f MiB\n",
                   bytes / (1024.0 * 1024.0));
        }
    }

    if (read_cgroup_value(id, "pids.current",
                          value, sizeof(value)) == 0) {
        printf("Current Processes: %s\n", value);
    }
}

static void show_filesystem(int id) {
    char path[PATH_MAX];

    printf("\nFILESYSTEM\n");
    printf("----------------------------------------\n");

    printf("Filesystem Type  : OverlayFS\n");

    snprintf(path, sizeof(path),
             DATA_BASE "/layers/container%d/upper", id);

    printf("Writable Layer   : %s\n", path);
    printf("Layer Exists     : %s\n",
           directory_exists(path) ? "YES" : "NO");

    snprintf(path, sizeof(path),
             DATA_BASE "/layers/container%d/work", id);

    printf("Work Directory   : %s\n", path);

    snprintf(path, sizeof(path),
             DATA_BASE "/layers/container%d/merged", id);

    printf("Merged Directory : %s\n", path);

    snprintf(path, sizeof(path),
             DATA_BASE "/volumes/container%d", id);

    printf("Persistent Volume: %s\n", path);
    printf("Volume Exists    : %s\n",
           directory_exists(path) ? "YES" : "NO");
}

static void show_published_ports(int id) {
    printf("\nPUBLISHED PORTS\n");
    printf("----------------------------------------\n");

    DIR *dir = opendir(PORT_DIR);

    if (!dir) {
        printf("None recorded\n");
        return;
    }

    struct dirent *entry;
    int count = 0;

    while ((entry = readdir(dir)) != NULL) {
        int file_id, host_port;
        char extra;

        if (sscanf(entry->d_name,
                   "c%d-p%d.pid%c",
                   &file_id, &host_port, &extra) != 2)
            continue;

        if (file_id != id)
            continue;

        char path[PATH_MAX];

        snprintf(path, sizeof(path),
                 PORT_DIR "/c%d-p%d.pid",
                 file_id, host_port);

        FILE *fp = fopen(path, "r");

        if (!fp)
            continue;

        long proxy_pid = -1;
        int target_port = -1;

        int parsed = fscanf(fp, "%ld %d",
                            &proxy_pid, &target_port);

        fclose(fp);

        if (parsed != 2 ||
            proxy_pid <= 1 ||
            target_port < 1 ||
            target_port > 65535)
            continue;

        if (kill((pid_t)proxy_pid, 0) < 0)
            continue;

        printf("127.0.0.1:%d -> 10.200.1.%d:%d\n",
               host_port, id + 1, target_port);

        count++;
    }

    closedir(dir);

    if (!count)
        printf("None active in recorded proxies\n");
}

int inspect_cli(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr,
                "Usage: sudo ./mydocker inspect ID\n");
        return 1;
    }

    int id = valid_id(argv[2]);

    if (id < 0) {
        fprintf(stderr,
                "Invalid container ID (1-20)\n");
        return 1;
    }

    int pid = find_container(id);

    char layer[PATH_MAX];
    char volume[PATH_MAX];
    char cgroup[PATH_MAX];

    snprintf(layer, sizeof(layer),
             DATA_BASE "/layers/container%d/upper", id);

    snprintf(volume, sizeof(volume),
             DATA_BASE "/volumes/container%d", id);

    snprintf(cgroup, sizeof(cgroup),
             CGROUP_BASE "/container%d", id);

    if (pid < 0 &&
        !directory_exists(layer) &&
        !directory_exists(volume) &&
        !directory_exists(cgroup)) {
        fprintf(stderr,
                "Container %d not found\n", id);
        return 1;
    }

    printf("\n========== MINIDOCKER INSPECT ==========\n");

    printf("\nCONTAINER INFORMATION\n");
    printf("----------------------------------------\n");

    printf("Container ID     : %d\n", id);
    printf("Name             : mini-container-%d\n", id);
    printf("Status           : %s\n",
           pid > 0 ? "RUNNING" : "STOPPED");

    if (pid > 0)
        printf("Host PID         : %d\n", pid);
    else
        printf("Host PID         : -\n");

    printf("IP Address       : 10.200.1.%d\n", id + 1);

    if (pid > 0)
        show_resource_limits(id);
    else
        printf("\nRESOURCE LIMITS\n"
               "----------------------------------------\n"
               "Container stopped; live cgroup values "
               "unavailable.\n");

    show_filesystem(id);
    show_published_ports(id);

    printf("\n========================================\n");

    return 0;
}

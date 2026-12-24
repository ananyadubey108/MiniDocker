
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <unistd.h>
#include <sys/stat.h>

#define CGROUP_BASE "/sys/fs/cgroup/minidocker-test"

static int parse_integer(const char *text, long min, long max,
                         long *result) {
    char *end;
    errno = 0;
    long value = strtol(text, &end, 10);

    if (errno || end == text || *end != '\0' ||
        value < min || value > max)
        return -1;

    *result = value;
    return 0;
}

static int read_number(const char *path,
                       unsigned long long *value) {
    FILE *fp = fopen(path, "r");

    if (!fp)
        return -1;

    int ok = fscanf(fp, "%llu", value) == 1;
    fclose(fp);

    return ok ? 0 : -1;
}

static int write_value(const char *path, const char *value) {
    FILE *fp = fopen(path, "w");

    if (!fp) {
        perror(path);
        return -1;
    }

    int ok = fprintf(fp, "%s\n", value) >= 0;

    if (fclose(fp) != 0)
        ok = 0;

    if (!ok)
        fprintf(stderr, "Failed to write %s\n", path);

    return ok ? 0 : -1;
}

int update_cli(int argc, char **argv) {
    if (argc < 5 || argc > 7 || argc % 2 == 0) {
        fprintf(stderr,
                "Usage: sudo ./mydocker update ID "
                "[--cpu PERCENT] [--memory MIB]\n"
                "Example: sudo ./mydocker update 13 "
                "--cpu 75 --memory 200M\n");
        return 1;
    }

    long id;

    if (parse_integer(argv[2], 1, 20, &id) < 0) {
        fprintf(stderr, "Invalid container ID (1-20).\n");
        return 1;
    }

    long cpu = -1;
    long memory = -1;

    for (int i = 3; i < argc; i += 2) {
        if (strcmp(argv[i], "--cpu") == 0) {
            if (cpu != -1 ||
                parse_integer(argv[i + 1], 1, 100, &cpu) < 0) {
                fprintf(stderr, "CPU must be 1-100 percent.\n");
                return 1;
            }
        } else if (strcmp(argv[i], "--memory") == 0) {
            char value[32];
            size_t len = strlen(argv[i + 1]);

            if (len == 0 || len >= sizeof(value)) {
                fprintf(stderr, "Invalid memory value.\n");
                return 1;
            }

            strcpy(value, argv[i + 1]);

            if (value[len - 1] == 'M' ||
                value[len - 1] == 'm')
                value[len - 1] = '\0';

            if (memory != -1 ||
                parse_integer(value, 16, 4096, &memory) < 0) {
                fprintf(stderr,
                        "Memory must be 16-4096 MiB.\n");
                return 1;
            }
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 1;
        }
    }

    char directory[PATH_MAX];
    snprintf(directory, sizeof(directory),
             CGROUP_BASE "/container%ld", id);

    struct stat st;

    if (stat(directory, &st) < 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr,
                "Container %ld is not running or has no cgroup.\n",
                id);
        return 1;
    }

    char path[PATH_MAX];
    char value[128];

    if (memory >= 0) {
        snprintf(path, sizeof(path),
                 CGROUP_BASE "/container%ld/memory.current", id);

        unsigned long long current = 0;

        if (read_number(path, &current) < 0) {
            fprintf(stderr, "Cannot read current memory usage.\n");
            return 1;
        }

        unsigned long long requested =
            (unsigned long long)memory * 1024ULL * 1024ULL;

        if (requested < current) {
            fprintf(stderr,
                    "Cannot reduce memory to %ld MiB: "
                    "current usage is %.2f MiB.\n",
                    memory, current / (1024.0 * 1024.0));
            return 1;
        }
    }

    if (cpu >= 0) {
        snprintf(path, sizeof(path),
                 CGROUP_BASE "/container%ld/cpu.max", id);

        snprintf(value, sizeof(value),
                 "%ld 100000", cpu * 1000);

        if (write_value(path, value) < 0)
            return 1;

        printf("Container %ld CPU limit updated to %ld%%\n",
               id, cpu);
    }

    if (memory >= 0) {
        snprintf(path, sizeof(path),
                 CGROUP_BASE "/container%ld/memory.max", id);

        snprintf(value, sizeof(value),
                 "%llu",
                 (unsigned long long)memory *
                 1024ULL * 1024ULL);

        if (write_value(path, value) < 0)
            return 1;

        printf("Container %ld memory limit updated to %ld MiB\n",
               id, memory);
    }

    printf("Resource limits updated without restarting the container.\n");

    return 0;
}

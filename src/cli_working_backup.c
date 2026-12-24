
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

#define BASE_CGROUP "/minidocker-test"

void show_help(void) {
    printf("\n===== MINI DOCKER CLI =====\n");
    printf("Commands:\n");
    printf("  run       Start containers\n");
    printf("  ps        List running containers\n");
    printf("  exec ID   Enter container 1 or 2\n");
    printf("  stop ID   Stop container 1 or 2\n");
    printf("  help      Show commands\n");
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
            char *p = strchr(line, '\n');
            if (p) *p = '\0';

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

                while (*p && isspace((unsigned char)*p))
                    p++;

                nspid = atoi(p);

                while (isdigit((unsigned char)*p))
                    p++;

                while (*p && isspace((unsigned char)*p))
                    p++;

                if (*p)
                    nspid = atoi(p);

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

static void list_containers(void) {
    printf("%-15s %-10s %-16s %-12s\n",
           "CONTAINER", "PID", "IP", "STATUS");

    for (int id = 1; id <= 2; id++) {
        int pid = find_container(id);

        if (pid > 0) {
            char name[32];
            char ip[32];

            snprintf(name, sizeof(name),
                     "container%d", id);

            snprintf(ip, sizeof(ip),
                     "10.200.1.%d", id + 1);

            printf("%-15s %-10d %-16s %-12s\n",
                   name, pid, ip, "RUNNING");
        }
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
    snprintf(pidstr, sizeof(pidstr), "%d", pid);

    printf("Entering container %d (host PID %d)...\n",
           id, pid);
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


static int stop_container(int id) {
    int pid = find_container(id);

    if (pid < 0) {
        fprintf(stderr,
                "Container %d is not running\n", id);
        return 1;
    }

    printf("Stopping container %d (PID %d)...\n",
           id, pid);

    if (kill(pid, SIGKILL) == -1) {
        perror("kill");
        return 1;
    }

    for (int i = 0; i < 30; i++) {
        usleep(100000);

        if (find_container(id) < 0) {
            printf("Container %d stopped successfully!\n",
                   id);
            return 0;
        }
    }

    fprintf(stderr,
            "Container %d has not disappeared yet.\n",
            id);
    return 1;
}


int handle_cli(int argc, char *argv[]) {
    if (argc < 2 || strcmp(argv[1], "help") == 0) {
        show_help();
        return 0;
    }

    if (strcmp(argv[1], "ps") == 0) {
        list_containers();
        return 0;
    }

    if (strcmp(argv[1], "exec") == 0 ||
        strcmp(argv[1], "stop") == 0) {

        if (argc != 3) {
            fprintf(stderr,
                    "Usage: sudo ./mydocker %s <1|2>\n",
                    argv[1]);
            return 1;
        }

        char *end;
        errno = 0;
        long id = strtol(argv[2], &end, 10);

        if (errno != 0 || end == argv[2] ||
            *end != '\0' || id < 1 || id > 2) {
            fprintf(stderr, "Invalid container ID\n");
            return 1;
        }

        if (strcmp(argv[1], "exec") == 0)
            return exec_container((int)id);

        return stop_container((int)id);
    }

    fprintf(stderr, "Unknown command: %s\n", argv[1]);
    return 1;
}

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>
#include <fcntl.h>
#include <limits.h>
#include <ctype.h>
#include <time.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#define PORT_STATE_DIR "/var/lib/minidocker/ports"

static int parse_number(const char *s, int low, int high) {
    char *end;
    errno = 0;
    long n = strtol(s, &end, 10);

    if (errno || end == s || *end || n < low || n > high)
        return -1;

    return (int)n;
}

static void pid_path(int id, int host_port,
                     char *out, size_t size) {
    snprintf(out, size, PORT_STATE_DIR "/c%d-p%d.pid",
             id, host_port);
}

static int read_pid(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;

    long pid = -1;
    if (fscanf(f, "%ld", &pid) != 1)
        pid = -1;

    fclose(f);

    return pid > 1 && pid <= INT_MAX ? (int)pid : -1;
}

static int process_exists(int pid) {
    return pid > 1 &&
           (kill(pid, 0) == 0 || errno == EPERM);
}

static int write_all(int fd, const char *data, size_t length) {
    while (length) {
        ssize_t n = write(fd, data, length);

        if (n < 0 && errno == EINTR)
            continue;

        if (n <= 0)
            return -1;

        data += n;
        length -= (size_t)n;
    }

    return 0;
}

static int relay(int client, int server) {
    char buffer[8192];
    int client_open = 1;
    int server_open = 1;

    while (client_open || server_open) {
        fd_set rfds;
        FD_ZERO(&rfds);

        if (client_open)
            FD_SET(client, &rfds);

        if (server_open)
            FD_SET(server, &rfds);

        int maxfd = client > server ? client : server;

        int ready = select(maxfd + 1, &rfds,
                           NULL, NULL, NULL);

        if (ready < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }

        if (client_open && FD_ISSET(client, &rfds)) {
            ssize_t n = read(client, buffer, sizeof(buffer));

            if (n > 0) {
                if (write_all(server, buffer, (size_t)n) < 0)
                    return -1;
            } else {
                client_open = 0;
                shutdown(server, SHUT_WR);
            }
        }

        if (server_open && FD_ISSET(server, &rfds)) {
            ssize_t n = read(server, buffer, sizeof(buffer));

            if (n > 0) {
                if (write_all(client, buffer, (size_t)n) < 0)
                    return -1;
            } else {
                server_open = 0;
                shutdown(client, SHUT_WR);
            }
        }
    }

    return 0;
}

static void serve_client(int client, int id, int target_port) {
    int server = socket(AF_INET, SOCK_STREAM, 0);

    if (server < 0)
        _exit(1);

    struct sockaddr_in target = {0};
    target.sin_family = AF_INET;
    target.sin_port = htons((unsigned short)target_port);

    char ip[32];
    snprintf(ip, sizeof(ip), "10.200.1.%d", id + 1);

    if (inet_pton(AF_INET, ip, &target.sin_addr) != 1) {
        close(server);
        _exit(1);
    }

    if (connect(server, (struct sockaddr *)&target,
                sizeof(target)) == 0)
        relay(client, server);

    close(server);
    close(client);
    _exit(0);
}

static void run_proxy(int listener, int id, int target_port) {
    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_IGN);

    for (;;) {
        int client = accept(listener, NULL, NULL);

        if (client < 0) {
            if (errno == EINTR)
                continue;
            break;
        }

        pid_t child = fork();

        if (child == 0) {
            close(listener);
            serve_client(client, id, target_port);
        }

        close(client);
    }

    close(listener);
}

static int publish_port(int id, int host_port, int target_port) {
    if (mkdir("/var/lib/minidocker", 0755) < 0 &&
        errno != EEXIST) {
        perror("mkdir");
        return 1;
    }

    if (mkdir(PORT_STATE_DIR, 0755) < 0 &&
        errno != EEXIST) {
        perror("mkdir ports");
        return 1;
    }

    char path[PATH_MAX];
    pid_path(id, host_port, path, sizeof(path));

    int old_pid = read_pid(path);

    if (process_exists(old_pid)) {
        fprintf(stderr,
                "Port publishing already exists for "
                "container %d on host port %d\n",
                id, host_port);
        return 1;
    }

    int listener = socket(AF_INET, SOCK_STREAM, 0);

    if (listener < 0) {
        perror("socket");
        return 1;
    }

    int reuse = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR,
               &reuse, sizeof(reuse));

    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_port = htons((unsigned short)host_port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (bind(listener, (struct sockaddr *)&address,
             sizeof(address)) < 0) {
        perror("bind localhost port");
        close(listener);
        return 1;
    }

    if (listen(listener, 32) < 0) {
        perror("listen");
        close(listener);
        return 1;
    }

    pid_t child = fork();

    if (child < 0) {
        perror("fork");
        close(listener);
        return 1;
    }

    if (child == 0) {
        if (setsid() < 0)
            _exit(1);

        int nullfd = open("/dev/null", O_RDWR);

        if (nullfd >= 0) {
            dup2(nullfd, STDIN_FILENO);
            dup2(nullfd, STDOUT_FILENO);
            dup2(nullfd, STDERR_FILENO);

            if (nullfd > 2)
                close(nullfd);
        }

        run_proxy(listener, id, target_port);
        _exit(0);
    }

    close(listener);

    FILE *f = fopen(path, "w");

    if (!f) {
        perror("save port state");
        kill(child, SIGTERM);
        waitpid(child, NULL, 0);
        return 1;
    }

    fprintf(f, "%ld %d\n", (long)child, target_port);
    fclose(f);

    printf("Published localhost:%d -> 10.200.1.%d:%d\n",
           host_port, id + 1, target_port);
    printf("Proxy PID: %ld\n", (long)child);

    return 0;
}

static int unpublish_port(int id, int host_port) {
    char path[PATH_MAX];
    pid_path(id, host_port, path, sizeof(path));

    int pid = read_pid(path);

    if (pid < 0) {
        fprintf(stderr, "No port publishing record found.\n");
        return 1;
    }

    if (process_exists(pid) && kill(pid, SIGTERM) < 0) {
        perror("kill proxy");
        return 1;
    }

    if (unlink(path) < 0) {
        perror("unlink port state");
        return 1;
    }

    printf("Unpublished container %d host port %d\n",
           id, host_port);

    return 0;
}

int port_cli(int argc, char **argv) {
    int publishing = strcmp(argv[1], "publish") == 0;

    if ((publishing && argc != 5) ||
        (!publishing && argc != 4)) {
        fprintf(stderr,
                "Usage:\n"
                "  sudo ./mydocker publish ID HOST_PORT CONTAINER_PORT\n"
                "  sudo ./mydocker unpublish ID HOST_PORT\n");
        return 1;
    }

    int id = parse_number(argv[2], 1, 20);
    int host_port = parse_number(argv[3], 1, 65535);

    if (id < 0 || host_port < 0) {
        fprintf(stderr, "Invalid container ID or host port.\n");
        return 1;
    }

    if (!publishing)
        return unpublish_port(id, host_port);

    int target_port = parse_number(argv[4], 1, 65535);

    if (target_port < 0) {
        fprintf(stderr, "Invalid container port.\n");
        return 1;
    }

    return publish_port(id, host_port, target_port);
}

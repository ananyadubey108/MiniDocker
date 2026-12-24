
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>
#include <errno.h>
#include <string.h>

int main(void) {
    int created = 0;

    printf("Testing maximum process limit...\n");
    fflush(stdout);

    for (int i = 0; i < 30; i++) {
        pid_t pid = fork();

        if (pid < 0) {
            printf("Process creation blocked: %s\n",
                   strerror(errno));
            break;
        }

        if (pid == 0) {
            sleep(10);
            _exit(0);
        }

        created++;
        printf("Created child process %d\n", created);
        fflush(stdout);
    }

    printf("Total children created: %d\n", created);
    fflush(stdout);

    for (int i = 0; i < created; i++)
        wait(NULL);

    return 0;
}

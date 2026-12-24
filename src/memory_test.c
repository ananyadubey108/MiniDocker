
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    size_t size = 150UL * 1024 * 1024;

    printf("Trying to use 150 MiB RAM...\n");
    fflush(stdout);

    volatile char *memory = malloc(size);

    if (memory == NULL) {
        perror("malloc");
        return 1;
    }

    // Touch every memory page
    for (size_t i = 0; i < size; i += 4096) {
        memory[i] = 1;
    }

    printf("All memory pages touched!\n");
    fflush(stdout);

    // Keep accessing pages so they remain needed
    for (int round = 0; round < 5; round++) {
        for (size_t i = 0; i < size; i += 4096) {
            memory[i]++;
        }
        sleep(1);
    }

    free((void *)memory);
    return 0;
}

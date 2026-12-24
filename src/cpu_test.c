
#include <stdio.h>
#include <time.h>

int main(void) {
    struct timespec start, now;
    volatile unsigned long long count = 0;

    clock_gettime(CLOCK_MONOTONIC, &start);

    printf("CPU stress test started (5 seconds)...\n");
    fflush(stdout);

    do {
        for (int i = 0; i < 100000; i++)
            count++;

        clock_gettime(CLOCK_MONOTONIC, &now);

    } while ((now.tv_sec - start.tv_sec) +
             (now.tv_nsec - start.tv_nsec) / 1e9 < 5.0);

    printf("CPU test completed!\n");
    printf("Iterations: %llu\n", count);

    return 0;
}

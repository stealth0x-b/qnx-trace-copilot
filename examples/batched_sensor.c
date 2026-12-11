/* batched_sensor.c - the fix the AI is expected to propose for chatty_sensor.c.
 * Samples are collected at the real sensor rate (1 kHz) and sent 100 at a time:
 * 10 messages per second instead of tens of thousands, and no busy loop.
 * Build: qcc -Vgcc_ntox86_64 -O2 -Wall -o batched_sensor batched_sensor.c
 */
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/neutrino.h>
#include <time.h>

#define BATCH 100

static int chid;

static void *logger(void *arg) {
    (void)arg;
    double batch[BATCH];
    for (;;) {
        int rcvid = MsgReceive(chid, batch, sizeof batch, NULL);
        if (rcvid > 0) {
            MsgReply(rcvid, EOK, NULL, 0);
        }
    }
    return NULL;
}

int main(void) {
    chid = ChannelCreate(0);
    if (chid == -1) { perror("ChannelCreate"); return EXIT_FAILURE; }
    pthread_t t;
    pthread_create(&t, NULL, logger, NULL);
    int coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);
    if (coid == -1) { perror("ConnectAttach"); return EXIT_FAILURE; }
    double batch[BATCH];
    double value = 0.0;
    const struct timespec period = { 0, 1000000 };      /* 1 ms = 1 kHz sensor */
    for (;;) {
        for (int i = 0; i < BATCH; i++) {
            value += 0.001;
            batch[i] = value;
            clock_nanosleep(CLOCK_MONOTONIC, 0, &period, NULL);
        }
        MsgSend(coid, batch, sizeof batch, NULL, 0);    /* one message per 100 samples */
    }
}

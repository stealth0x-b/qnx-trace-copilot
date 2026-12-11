/* chatty_sensor.c - deliberately inefficient QNX program for the demo.
 * A "sensor" thread sends ONE sample per message to a "logger" thread,
 * as fast as it can: tens of thousands of MsgSend() calls per second.
 * QNX Trace Copilot should flag it as "Chatty IPC" and suggest batching.
 * Build: qcc -Vgcc_ntox86_64 -O2 -Wall -o chatty_sensor chatty_sensor.c
 */
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/neutrino.h>

static int chid;

static void *logger(void *arg) {
    (void)arg;
    double sample;
    unsigned long count = 0;
    for (;;) {
        int rcvid = MsgReceive(chid, &sample, sizeof sample, NULL);
        if (rcvid > 0) {
            count++;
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
    double value = 0.0;
    for (;;) {
        value += 0.001;                                  /* "read" the sensor */
        MsgSend(coid, &value, sizeof value, NULL, 0);    /* one message per sample: wasteful */
    }
}

#pragma once
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "freertos/FreeRTOS.h"

struct hg_queue {
    pthread_mutex_t lock;
    pthread_cond_t ready;
    size_t item, cap, count, head;
    unsigned char *data;
};
typedef struct hg_queue *QueueHandle_t;

static inline QueueHandle_t xQueueCreate(size_t length, size_t item_size)
{
    struct hg_queue *q = calloc(1, sizeof(*q));
    if (q == NULL) return NULL;
    q->data = malloc(length * item_size);
    q->item = item_size; q->cap = length;
    pthread_mutex_init(&q->lock, NULL);
    pthread_cond_init(&q->ready, NULL);
    return q;
}

/* Non-blocking send only (ticks is always 0 in this project). */
static inline BaseType_t xQueueSend(QueueHandle_t q, const void *item, TickType_t ticks)
{
    BaseType_t ok = pdFALSE;
    (void)ticks;
    pthread_mutex_lock(&q->lock);
    if (q->count < q->cap) {
        memcpy(q->data + ((q->head + q->count) % q->cap) * q->item, item, q->item);
        q->count++;
        ok = pdTRUE;
        pthread_cond_signal(&q->ready);
    }
    pthread_mutex_unlock(&q->lock);
    return ok;
}

static inline BaseType_t xQueueReceive(QueueHandle_t q, void *item, TickType_t ticks)
{
    struct timespec until;
    BaseType_t ok = pdFALSE;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += ticks / 1000;
    until.tv_nsec += (long)(ticks % 1000) * 1000000L;
    if (until.tv_nsec >= 1000000000L) { until.tv_sec++; until.tv_nsec -= 1000000000L; }
    pthread_mutex_lock(&q->lock);
    while (q->count == 0) {
        if (pthread_cond_timedwait(&q->ready, &q->lock, &until) == ETIMEDOUT) break;
    }
    if (q->count > 0) {
        memcpy(item, q->data + q->head * q->item, q->item);
        q->head = (q->head + 1) % q->cap;
        q->count--;
        ok = pdTRUE;
    }
    pthread_mutex_unlock(&q->lock);
    return ok;
}

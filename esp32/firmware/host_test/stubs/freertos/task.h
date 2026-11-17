#pragma once
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#include "freertos/FreeRTOS.h"

static inline TickType_t xTaskGetTickCount(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (TickType_t)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
}

static inline void vTaskDelay(TickType_t ticks) { usleep(ticks * 1000); }

struct hg_task { void (*fn)(void *); void *arg; };
static void *hg_task_entry(void *p)
{
    struct hg_task t = *(struct hg_task *)p;
    t.fn(t.arg);
    return NULL;
}

static inline BaseType_t xTaskCreate(void (*fn)(void *), const char *name,
                                     unsigned stack, void *arg, int prio,
                                     void *handle)
{
    static struct hg_task task;
    pthread_t th;
    (void)name; (void)stack; (void)prio; (void)handle;
    task.fn = fn; task.arg = arg;
    return pthread_create(&th, NULL, hg_task_entry, &task) == 0 ? pdPASS : 0;
}

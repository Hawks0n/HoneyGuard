#pragma once
#include <pthread.h>
#include <stdlib.h>
#include "freertos/FreeRTOS.h"

typedef pthread_mutex_t *SemaphoreHandle_t;

static inline SemaphoreHandle_t xSemaphoreCreateMutex(void)
{
    pthread_mutex_t *m = malloc(sizeof(*m));
    if (m != NULL) pthread_mutex_init(m, NULL);
    return m;
}
static inline BaseType_t xSemaphoreTake(SemaphoreHandle_t m, TickType_t t)
{
    (void)t;
    return pthread_mutex_lock(m) == 0 ? pdTRUE : pdFALSE;
}
static inline BaseType_t xSemaphoreGive(SemaphoreHandle_t m)
{
    return pthread_mutex_unlock(m) == 0 ? pdTRUE : pdFALSE;
}

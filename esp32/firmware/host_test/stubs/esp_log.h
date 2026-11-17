#pragma once
#include <stdio.h>
#define HG_LOG(l, tag, fmt, ...) fprintf(stderr, l " %s: " fmt "\n", tag, ##__VA_ARGS__)
#define ESP_LOGE(tag, fmt, ...) HG_LOG("E", tag, fmt, ##__VA_ARGS__)
#define ESP_LOGW(tag, fmt, ...) HG_LOG("W", tag, fmt, ##__VA_ARGS__)
#define ESP_LOGI(tag, fmt, ...) HG_LOG("I", tag, fmt, ##__VA_ARGS__)

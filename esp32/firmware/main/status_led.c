/* Demonstration LEDs (see status_led.h). ESP-IDF only. */
#include <stdbool.h>
#include <stdint.h>

#include "driver/gpio.h"
#include "esp_err.h"
#include "esp_log.h"

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "honeyguard_config.h"
#include "honeyguard_report.h"
#include "status_led.h"

#define LED_STEP_MS     100   /* task period; the alert LED toggles each step */
#define LED_TASK_STACK  2048

static const char *TAG = "HG_LED";

static bool s_device_ok;
static bool s_alert_ok;
static bool s_running;
static volatile bool s_seen;
static volatile uint32_t s_last_event_ms;

static uint32_t now_ms(void)
{
    return (uint32_t)xTaskGetTickCount() * (uint32_t)portTICK_PERIOD_MS;
}

static bool setup_pin(int gpio)
{
    if (gpio < 0) {
        return false;
    }

    gpio_num_t pin = (gpio_num_t)gpio;

    if (gpio_reset_pin(pin) != ESP_OK ||
        gpio_set_direction(pin, GPIO_MODE_OUTPUT) != ESP_OK) {
        ESP_LOGW(TAG, "GPIO %d cannot drive an LED; that LED is disabled",
                 gpio);
        return false;
    }

    gpio_set_level(pin, 0);
    return true;
}

static void led_task(void *arg)
{
    bool blink = false;

    (void)arg;

    for (;;) {
        bool attack = s_seen &&
            (uint32_t)(now_ms() - s_last_event_ms) < HONEYGUARD_ALERT_HOLD_MS;

        if (s_device_ok) {
            /* The "IoT device": on normally, off while under attack. */
            gpio_set_level((gpio_num_t)HONEYGUARD_DEVICE_LED_GPIO,
                           attack ? 0U : 1U);
        }

        if (s_alert_ok) {
            blink = attack ? !blink : false;
            gpio_set_level((gpio_num_t)HONEYGUARD_ALERT_LED_GPIO,
                           blink ? 1U : 0U);
        }

        vTaskDelay(pdMS_TO_TICKS(LED_STEP_MS));
    }
}

void hg_led_init(void)
{
    if (s_running) {
        return;
    }

    s_device_ok = setup_pin(HONEYGUARD_DEVICE_LED_GPIO);
    s_alert_ok = setup_pin(HONEYGUARD_ALERT_LED_GPIO);

    if (!s_device_ok && !s_alert_ok) {
        return;
    }

    if (xTaskCreate(led_task, "hg_led", LED_TASK_STACK, NULL, 2, NULL)
            != pdPASS) {
        ESP_LOGW(TAG, "could not start LED task; LEDs disabled");
        return;
    }

    s_running = true;
    ESP_LOGI(TAG, "device LED on GPIO %d (on = normal, off = under attack), "
             "alert LED on GPIO %d (blinks during attack), hold %d ms",
             HONEYGUARD_DEVICE_LED_GPIO, HONEYGUARD_ALERT_LED_GPIO,
             (int)HONEYGUARD_ALERT_HOLD_MS);
}

/* Called by the reporter for every event a honeypot service detects. */
void hg_platform_event_seen(void)
{
    s_last_event_ms = now_ms();
    s_seen = true;
}

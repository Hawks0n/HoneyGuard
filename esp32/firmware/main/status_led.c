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

#define LED_STEP_MS     100   /* task period; the alarm LEDs toggle each step */
#define LED_TASK_STACK  2048

static const char *TAG = "HG_LED";

/* Two LED roles:
 *   "safe" LEDs  (device LED D23 + extra LED D25): ON normally, OFF on attack.
 *   "alarm" LEDs (blue D2 + extra LEDs D18/D19/D21/D22): OFF normally,
 *                 BLINK on attack. */
static bool s_safe1_ok;   /* HONEYGUARD_DEVICE_LED_GPIO (D23) */
static bool s_safe2_ok;   /* HONEYGUARD_EXTRA_LED5_GPIO (D25) */
static bool s_alarm_blue; /* HONEYGUARD_ALERT_LED_GPIO (D2) */
static bool s_alarm1_ok;  /* HONEYGUARD_EXTRA_LED1_GPIO (D18) */
static bool s_alarm2_ok;  /* HONEYGUARD_EXTRA_LED2_GPIO (D19) */
static bool s_alarm3_ok;  /* HONEYGUARD_EXTRA_LED3_GPIO (D21) */
static bool s_alarm4_ok;  /* HONEYGUARD_EXTRA_LED4_GPIO (D22) */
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

static void set_led(bool ok, int gpio, unsigned level)
{
    if (ok) {
        gpio_set_level((gpio_num_t)gpio, level);
    }
}

static void led_task(void *arg)
{
    bool blink = false;

    (void)arg;

    for (;;) {
        bool attack = s_seen &&
            (uint32_t)(now_ms() - s_last_event_ms) < HONEYGUARD_ALERT_HOLD_MS;

        /* Toggles every step so all alarm LEDs blink together. */
        blink = attack ? !blink : false;

        /* Safe LEDs: on normally, off while under attack. */
        unsigned safe = attack ? 0U : 1U;
        set_led(s_safe1_ok, HONEYGUARD_DEVICE_LED_GPIO, safe);
        set_led(s_safe2_ok, HONEYGUARD_EXTRA_LED5_GPIO, safe);

        /* Alarm LEDs: off normally, blink together while under attack. */
        unsigned alarm = (attack && blink) ? 1U : 0U;
        set_led(s_alarm_blue, HONEYGUARD_ALERT_LED_GPIO, alarm);
        set_led(s_alarm1_ok, HONEYGUARD_EXTRA_LED1_GPIO, alarm);
        set_led(s_alarm2_ok, HONEYGUARD_EXTRA_LED2_GPIO, alarm);
        set_led(s_alarm3_ok, HONEYGUARD_EXTRA_LED3_GPIO, alarm);
        set_led(s_alarm4_ok, HONEYGUARD_EXTRA_LED4_GPIO, alarm);

        vTaskDelay(pdMS_TO_TICKS(LED_STEP_MS));
    }
}

void hg_led_init(void)
{
    if (s_running) {
        return;
    }

    s_safe1_ok = setup_pin(HONEYGUARD_DEVICE_LED_GPIO);
    s_safe2_ok = setup_pin(HONEYGUARD_EXTRA_LED5_GPIO);
    s_alarm_blue = setup_pin(HONEYGUARD_ALERT_LED_GPIO);
    s_alarm1_ok = setup_pin(HONEYGUARD_EXTRA_LED1_GPIO);
    s_alarm2_ok = setup_pin(HONEYGUARD_EXTRA_LED2_GPIO);
    s_alarm3_ok = setup_pin(HONEYGUARD_EXTRA_LED3_GPIO);
    s_alarm4_ok = setup_pin(HONEYGUARD_EXTRA_LED4_GPIO);

    bool any = s_safe1_ok || s_safe2_ok || s_alarm_blue ||
               s_alarm1_ok || s_alarm2_ok || s_alarm3_ok || s_alarm4_ok;
    if (!any) {
        return;
    }

    /* Safe LEDs show "on" from the start; alarm LEDs stay off. */
    set_led(s_safe1_ok, HONEYGUARD_DEVICE_LED_GPIO, 1U);
    set_led(s_safe2_ok, HONEYGUARD_EXTRA_LED5_GPIO, 1U);

    if (xTaskCreate(led_task, "hg_led", LED_TASK_STACK, NULL, 2, NULL)
            != pdPASS) {
        ESP_LOGW(TAG, "could not start LED task; LEDs disabled");
        return;
    }

    s_running = true;
    ESP_LOGI(TAG, "safe LEDs on GPIO %d/%d: on normally, off under attack",
             HONEYGUARD_DEVICE_LED_GPIO, HONEYGUARD_EXTRA_LED5_GPIO);
    ESP_LOGI(TAG, "alarm LEDs on GPIO %d/%d/%d/%d/%d: off normally, blink "
             "during an attack (hold %d ms)",
             HONEYGUARD_ALERT_LED_GPIO, HONEYGUARD_EXTRA_LED1_GPIO,
             HONEYGUARD_EXTRA_LED2_GPIO, HONEYGUARD_EXTRA_LED3_GPIO,
             HONEYGUARD_EXTRA_LED4_GPIO, (int)HONEYGUARD_ALERT_HOLD_MS);
}

/* Called by the reporter for every event a honeypot service detects. */
void hg_platform_event_seen(void)
{
    s_last_event_ms = now_ms();
    s_seen = true;
}

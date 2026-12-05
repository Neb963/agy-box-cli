/* Disposable Fedora guest only: use KWin's explicitly authorized fake-input
 * protocol to operate real GUI prompts and native Konsole actions. Never
 * installed by the RPM or exposed to a box. Version 4 wire definitions. */
#include <linux/input-event-codes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <wayland-client.h>

static const struct wl_message requests[] = {
    {"authenticate", "ss", NULL}, {"pointer_motion", "ff", NULL},
    {"button", "uu", NULL}, {"axis", "uf", NULL},
    {"touch_down", "2uff", NULL}, {"touch_motion", "2uff", NULL},
    {"touch_up", "2u", NULL}, {"touch_cancel", "2", NULL},
    {"touch_frame", "2", NULL}, {"pointer_motion_absolute", "3ff", NULL},
    {"keyboard_key", "4uu", NULL}
};
static const struct wl_interface fake_interface = {
    "org_kde_kwin_fake_input", 4, 11, requests, 0, NULL
};
static struct wl_proxy *input;
static struct wl_display *display;

static void global(void *data, struct wl_registry *registry, uint32_t name,
                   const char *interface, uint32_t version)
{
    (void)data;
    if (!strcmp(interface, fake_interface.name) && version >= 4)
        input = wl_registry_bind(registry, name, &fake_interface, 4);
}
static void removed(void *data, struct wl_registry *r, uint32_t n)
{ (void)data; (void)r; (void)n; }
static const struct wl_registry_listener listener = {global, removed};

static void sync_display(void)
{
    if (wl_display_roundtrip(display) < 0) exit(4);
    usleep(30000);
}
static void key(unsigned code, unsigned state)
{
    wl_proxy_marshal_flags(input, 10, NULL, 4, 0, code, state);
    sync_display();
}
static void tap(unsigned code) { key(code, 1); key(code, 0); }

int main(void)
{
    display = wl_display_connect(NULL);
    if (!display) return 2;
    struct wl_registry *registry = wl_display_get_registry(display);
    wl_registry_add_listener(registry, &listener, NULL);
    sync_display();
    if (!input) return 3;
    wl_proxy_marshal_flags(input, 0, NULL, 4, 0,
                           "AGY disposable guest test", "Native desktop integration");
    sync_display();
    char line[256];
    while (fgets(line, sizeof(line), stdin)) {
        if (!strncmp(line, "hex ", 4)) {
            static const unsigned codes[] = {KEY_0,KEY_1,KEY_2,KEY_3,KEY_4,
                KEY_5,KEY_6,KEY_7,KEY_8,KEY_9,KEY_A,KEY_B,KEY_C,KEY_D,KEY_E,KEY_F};
            for (char *p = line + 4; *p && *p != '\n'; ++p) {
                unsigned i;
                if (*p >= '0' && *p <= '9') i = *p - '0';
                else if (*p >= 'a' && *p <= 'f') i = *p - 'a' + 10;
                else return 5;
                tap(codes[i]);
            }
        } else {
            unsigned a,b;
            if (sscanf(line,"key %u %u",&a,&b)==2 && b<=1) key(a,b);
            else if (sscanf(line,"tap %u",&a)==1) tap(a);
            else if (sscanf(line,"move %u %u",&a,&b)==2) {
                wl_proxy_marshal_flags(input,9,NULL,4,0,
                    wl_fixed_from_int(a),wl_fixed_from_int(b));
                sync_display();
            } else if (sscanf(line,"click %u %u",&a,&b)==2) {
                wl_proxy_marshal_flags(input,9,NULL,4,0,
                    wl_fixed_from_int(a),wl_fixed_from_int(b));
                sync_display();
                wl_proxy_marshal_flags(input,2,NULL,4,0,BTN_LEFT,1u);
                sync_display();
                wl_proxy_marshal_flags(input,2,NULL,4,0,BTN_LEFT,0u);
                sync_display();
            } else return 6;
        }
    }
    wl_display_disconnect(display);
    return 0;
}

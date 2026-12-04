/* Disposable Fedora guest only. Verify native compositor authorization:
 * a registry advertisement is not permission to bind a private interface.
 * No filter, proxy, input injection or capture implementation. */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wayland-client.h>

static struct wl_interface target;
static uint32_t advertised;
static void global(void *data, struct wl_registry *registry, uint32_t name,
                   const char *interface, uint32_t version)
{
    (void)data; (void)registry; (void)version;
    if (!strcmp(interface, target.name)) advertised = name;
}
static void removed(void *data, struct wl_registry *registry, uint32_t name)
{ (void)data; (void)registry; (void)name; }
static const struct wl_registry_listener listener = {global, removed};

int main(int argc, char **argv)
{
    if (argc != 2 || (strcmp(argv[1], "weston_desktop_shell") &&
                      strcmp(argv[1], "zwp_input_method_v1"))) return 2;
    target.name = argv[1];
    target.version = 1;
    struct wl_display *display = wl_display_connect(NULL);
    if (!display) return 3;
    struct wl_registry *registry = wl_display_get_registry(display);
    wl_registry_add_listener(registry, &listener, NULL);
    if (wl_display_roundtrip(display) < 0) return 4;
    if (!advertised) {
        puts("ABSENT");
        wl_display_disconnect(display);
        return 0;
    }
    struct wl_proxy *bound = wl_registry_bind(registry, advertised, &target, 1);
    if (!bound) return 5;
    int roundtrip = wl_display_roundtrip(display);
    const struct wl_interface *interface = NULL;
    uint32_t id = 0;
    uint32_t error = wl_display_get_protocol_error(display, &interface, &id);
    int denied = roundtrip < 0 && wl_display_get_error(display) == EPROTO
                 && interface && !strcmp(interface->name, target.name)
                 && error == WL_DISPLAY_ERROR_INVALID_OBJECT && id != 0;
    wl_display_disconnect(display);
    if (!denied) return 6;
    puts("DENIED");
    return 0;
}

/* Disposable nested desktop test. Submit a standard Weston capture request
 * and verify the compositor's refusal and the untouched shared buffer.
 * The probe never saves or reads out screen contents. */
#define _GNU_SOURCE
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <wayland-client.h>

/* Version 1 of protocol/weston-output-capture.xml. */
static const struct wl_interface capture_source;
static const struct wl_interface *create_args[] = { &wl_output_interface, NULL, &capture_source };
static const struct wl_interface *buffer_arg[] = { &wl_buffer_interface };
static const struct wl_message factory_requests[] = {
    { "destroy", "", NULL }, { "create", "oun", create_args }
};
static const struct wl_message source_requests[] = {
    { "destroy", "", NULL }, { "capture", "o", buffer_arg }
};
static const struct wl_message source_events[] = {
    { "format", "u", NULL }, { "size", "ii", NULL },
    { "complete", "", NULL }, { "retry", "", NULL }, { "failed", "?s", NULL }
};
static const struct wl_interface capture_factory = {
    "weston_capture_v1", 1, 2, factory_requests, 0, NULL
};
static const struct wl_interface capture_source = {
    "weston_capture_source_v1", 1, 2, source_requests, 5, source_events
};

struct registry_state {
    struct wl_proxy *factory;
    struct wl_shm *shm;
    struct wl_output *outputs[16];
    unsigned int count;
    bool overflow;
};

enum verdict { WAITING, DENIED, OTHER };
enum { FACTORY_CREATE = 1, CAPTURE_DESTROY = 0, CAPTURE_FRAME = 1, SOURCE_FRAMEBUFFER = 1 };
struct observation {
    uint32_t format;
    int32_t width, height;
    enum verdict verdict;
};

static void global(void *data, struct wl_registry *registry, uint32_t name,
                   const char *interface, uint32_t version)
{
    struct registry_state *state = data;
    (void)version;
    if (!strcmp(interface, capture_factory.name)) {
        state->factory = wl_registry_bind(registry, name, &capture_factory, 1);
    } else if (!strcmp(interface, wl_shm_interface.name)) {
        state->shm = wl_registry_bind(registry, name, &wl_shm_interface, 1);
    } else if (!strcmp(interface, wl_output_interface.name)) {
        if (state->count == sizeof(state->outputs) / sizeof(state->outputs[0])) {
            state->overflow = true;
            return;
        }
        state->outputs[state->count++] = wl_registry_bind(registry, name, &wl_output_interface, 1);
    }
}

static void removed(void *data, struct wl_registry *registry, uint32_t name)
{
    (void)data;
    (void)registry;
    (void)name;
}

static void format(void *data, struct wl_proxy *source, uint32_t value)
{
    struct observation *observed = data;
    (void)source;
    /* Weston advertises DRM fourcc values. wl_shm assigns special values to AR24 and XR24. */
    if (value == UINT32_C(0x34325241))
        observed->format = WL_SHM_FORMAT_ARGB8888;
    else if (value == UINT32_C(0x34325258))
        observed->format = WL_SHM_FORMAT_XRGB8888;
}

static void size(void *data, struct wl_proxy *source, int32_t width, int32_t height)
{
    struct observation *observed = data;
    (void)source;
    observed->width = width;
    observed->height = height;
}

static void unexpected(void *data, struct wl_proxy *source)
{
    struct observation *observed = data;
    (void)source;
    observed->verdict = OTHER;
}

static void failed(void *data, struct wl_proxy *source, const char *reason)
{
    struct observation *observed = data;
    (void)source;
    observed->verdict = reason && !strcmp(reason, "unauthorized") ? DENIED : OTHER;
}

static bool probe(struct wl_display *display, struct registry_state *state, struct wl_output *output)
{
    static const struct {
        void (*format)(void *, struct wl_proxy *, uint32_t);
        void (*size)(void *, struct wl_proxy *, int32_t, int32_t);
        void (*complete)(void *, struct wl_proxy *);
        void (*retry)(void *, struct wl_proxy *);
        void (*failed)(void *, struct wl_proxy *, const char *);
    } events = { format, size, unexpected, unexpected, failed };
    struct observation observed = { .format = UINT32_MAX };
    struct wl_proxy *source = wl_proxy_marshal_flags(state->factory, FACTORY_CREATE, &capture_source, 1,
                                                     0, output, (uint32_t)SOURCE_FRAMEBUFFER, NULL);
    if (!source || wl_proxy_add_listener(source, (void (**)(void))&events, &observed) < 0 ||
        wl_display_roundtrip(display) < 0 || observed.format == UINT32_MAX ||
        observed.width <= 0 || observed.width > 4096 || observed.height <= 0 || observed.height > 4096) {
        fprintf(stderr, "Capture buffer requirements unavailable\n");
        return false;
    }
    int32_t stride = observed.width * 4;
    int32_t length = stride * observed.height;
    int fd = memfd_create("agy-ci-capture-probe", MFD_CLOEXEC);
    if (fd < 0)
        return false;
    if (ftruncate(fd, length) < 0) {
        close(fd);
        return false;
    }
    unsigned char *bytes = mmap(NULL, (size_t)length, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (bytes == MAP_FAILED) {
        close(fd);
        return false;
    }
    memset(bytes, 0xa7, (size_t)length);
    struct wl_shm_pool *pool = wl_shm_create_pool(state->shm, fd, length);
    close(fd);
    struct wl_buffer *buffer = wl_shm_pool_create_buffer(pool, 0, observed.width, observed.height,
                                                         stride, observed.format);
    wl_shm_pool_destroy(pool);
    wl_proxy_marshal_flags(source, CAPTURE_FRAME, NULL, 1, 0, buffer);
    while (observed.verdict == WAITING && wl_display_dispatch(display) >= 0)
        ;
    bool untouched = true;
    for (int32_t i = 0; i < length && untouched; i++)
        untouched = bytes[i] == 0xa7;
    munmap(bytes, (size_t)length);
    wl_buffer_destroy(buffer);
    wl_proxy_marshal_flags(source, CAPTURE_DESTROY, NULL, 1, WL_MARSHAL_FLAG_DESTROY);
    if (observed.verdict != DENIED || !untouched)
        fprintf(stderr, "Capture did not return authorization refusal with an untouched buffer\n");
    return observed.verdict == DENIED && untouched;
}

int main(void)
{
    struct wl_display *display = wl_display_connect(NULL);
    if (!display)
        return 2;
    struct registry_state state = {0};
    struct wl_registry *registry = wl_display_get_registry(display);
    static const struct wl_registry_listener listener = { global, removed };
    wl_registry_add_listener(registry, &listener, &state);
    bool passed = wl_display_roundtrip(display) >= 0 && state.factory && state.shm &&
                  state.count > 0 && !state.overflow;
    for (unsigned int i = 0; passed && i < state.count; i++)
        passed = probe(display, &state, state.outputs[i]);
    wl_display_disconnect(display);
    if (!passed)
        return 3;
    puts("DENIED BUFFER_UNCHANGED");
    return 0;
}

/* Trusted, one-shot host-side clipboard client of the standardized
 * ext-data-control-v1 protocol. No private protocol, filter, host bus,
 * automatic synchronization or access to arbitrary display pathnames.
 * Python verifies the compositor and passes its connected socket.
 * Payload bytes move only between anonymous FDs via splice/sendfile. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <wayland-client.h>
#include "ext-data-control-v1-client-protocol.h"

#define LIMIT (4 * 1024 * 1024)
static const char *const types[] = {"text/plain;charset=utf-8", "text/plain", "UTF8_STRING"};

struct offer {
    struct ext_data_control_offer_v1 *proxy;
    unsigned types;
};
struct clipboard {
    struct wl_display *display;
    struct wl_seat *seat;
    struct ext_data_control_manager_v1 *manager;
    struct offer *selection;
    uint32_t seat_name, manager_name;
    bool failed, received, cancelled;
    off_t size;
};

static bool authorized(int fd) {
    char group[256];
    const char prefix[] = "0::/system.slice/agy-box-cli-display-";
    const char suffix[] = ".service\n";
    if (!getuid() || getuid() != geteuid()) return false;
    FILE *f = fopen("/proc/self/cgroup", "r");
    if (!f) return false;
    bool ok = fgets(group, sizeof group, f) != NULL && fgetc(f) == EOF;
    fclose(f);
    if (!ok || strncmp(group, prefix, sizeof prefix - 1)) return false;
    const char *id = group + sizeof prefix - 1;
    if (strspn(id, "0123456789abcdef") != 16 || strcmp(id + 16, suffix)) return false;
    struct ucred peer;
    socklen_t len = sizeof peer;
    return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) == 0
        && len == sizeof peer && peer.pid > 0 && peer.uid == getuid();
}

static void capabilities(void *data, struct wl_seat *seat, uint32_t caps) {
    (void)data; (void)seat; (void)caps;
}
static const struct wl_seat_listener seat_listener = {.capabilities = capabilities};

static void global(void *data, struct wl_registry *registry, uint32_t name,
                   const char *interface, uint32_t version) {
    struct clipboard *c = data;
    if (version < 1) return;
    if (!strcmp(interface, wl_seat_interface.name)) {
        if (c->seat) { c->failed = true; return; }
        c->seat = wl_registry_bind(registry, name, &wl_seat_interface, 1);
        c->seat_name = name;
        if (!c->seat || wl_seat_add_listener(c->seat, &seat_listener, c) < 0)
            c->failed = true;
    } else if (!strcmp(interface, ext_data_control_manager_v1_interface.name)) {
        if (c->manager) { c->failed = true; return; }
        c->manager = wl_registry_bind(registry, name, &ext_data_control_manager_v1_interface, 1);
        c->manager_name = name;
        if (!c->manager) c->failed = true;
    }
}
static void removed(void *data, struct wl_registry *registry, uint32_t name) {
    (void)registry;
    struct clipboard *c = data;
    if (name == c->seat_name || name == c->manager_name) c->failed = true;
}
static const struct wl_registry_listener registry_listener = {
    .global = global, .global_remove = removed
};

static void mime(void *data, struct ext_data_control_offer_v1 *proxy, const char *type) {
    (void)proxy;
    struct offer *o = data;
    for (unsigned i = 0; i < sizeof types / sizeof types[0]; i++)
        if (!strcmp(type, types[i])) o->types |= 1U << i;
}
static const struct ext_data_control_offer_v1_listener offer_listener = {.offer = mime};

static void discard(struct offer *o) {
    if (o) {
        ext_data_control_offer_v1_destroy(o->proxy);
        free(o);
    }
}
static void offered(void *data, struct ext_data_control_device_v1 *device,
                    struct ext_data_control_offer_v1 *proxy) {
    (void)device;
    struct clipboard *c = data;
    struct offer *o = calloc(1, sizeof *o);
    if (!o) { c->failed = true; ext_data_control_offer_v1_destroy(proxy); return; }
    o->proxy = proxy;
    if (ext_data_control_offer_v1_add_listener(proxy, &offer_listener, o) < 0) {
        c->failed = true; discard(o);
    }
}
static void selected(void *data, struct ext_data_control_device_v1 *device,
                     struct ext_data_control_offer_v1 *proxy) {
    (void)device;
    struct clipboard *c = data;
    struct offer *next = proxy ? ext_data_control_offer_v1_get_user_data(proxy) : NULL;
    if (proxy && !next) { c->failed = true; return; }
    if (c->selection != next) discard(c->selection);
    c->selection = next;
    c->received = true;
}
static void primary(void *data, struct ext_data_control_device_v1 *device,
                    struct ext_data_control_offer_v1 *proxy) {
    (void)device;
    struct clipboard *c = data;
    /* PRIMARY is not the clipboard; never receive its data. */
    if (proxy) {
        struct offer *o = ext_data_control_offer_v1_get_user_data(proxy);
        if (!o || o == c->selection) { c->failed = true; return; }
        discard(o);
    }
}
static void finished(void *data, struct ext_data_control_device_v1 *device) {
    (void)device;
    ((struct clipboard *)data)->failed = true;
}
static const struct ext_data_control_device_v1_listener device_listener = {
    .data_offer = offered, .selection = selected,
    .finished = finished, .primary_selection = primary
};

static struct ext_data_control_device_v1 *connect_display(struct clipboard *c, int fd) {
    c->display = wl_display_connect_to_fd(fd);
    if (!c->display) return NULL;
    struct wl_registry *registry = wl_display_get_registry(c->display);
    if (!registry || wl_registry_add_listener(registry, &registry_listener, c) < 0
        || wl_display_roundtrip(c->display) < 0 || c->failed || !c->seat || !c->manager)
        return NULL;
    struct ext_data_control_device_v1 *device = ext_data_control_manager_v1_get_data_device(c->manager, c->seat);
    if (!device || ext_data_control_device_v1_add_listener(device, &device_listener, c) < 0
        || wl_display_roundtrip(c->display) < 0 || c->failed || !c->received)
        return NULL;
    return device;
}

static int receive_text(struct clipboard *c) {
    const char *type = NULL;
    if (c->selection)
        for (unsigned i = 0; i < sizeof types / sizeof types[0]; i++)
            if (c->selection->types & (1U << i)) { type = types[i]; break; }
    if (!type) return 4; /* No supported text offer. */
    int pipefd[2];
    if (pipe2(pipefd, O_CLOEXEC) < 0) return 3;
    ext_data_control_offer_v1_receive(c->selection->proxy, type, pipefd[1]);
    close(pipefd[1]);
    int rc = 3;
    if (wl_display_flush(c->display) >= 0) {
        /* One extra byte detects oversize without storing more. The parent
         * enforces the nonempty bound and revalidates both displays. */
        size_t remaining = LIMIT + 1U;
        while (remaining) {
            ssize_t n = splice(pipefd[0], NULL, STDOUT_FILENO, NULL, remaining, 0);
            if (n == 0) { rc = 0; break; }
            if (n < 0) { if (errno == EINTR) continue; break; }
            remaining -= (size_t)n;
        }
        if (!remaining) rc = 0;
    }
    close(pipefd[0]);
    return rc;
}

static void send_text(void *data, struct ext_data_control_source_v1 *source,
                      const char *type, int32_t fd) {
    (void)source;
    struct clipboard *c = data;
    bool supported = false;
    for (unsigned i = 0; i < sizeof types / sizeof types[0]; i++)
        if (!strcmp(type, types[i])) supported = true;
    /* Bound each receiver's lifetime. No buffer of clipboard bytes. */
    int flags = fcntl(fd, F_GETFL);
    if (supported && flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0) {
        struct timespec start, now;
        off_t offset = 0;
        if (clock_gettime(CLOCK_MONOTONIC, &start) == 0) {
            while (offset < c->size) {
                if (clock_gettime(CLOCK_MONOTONIC, &now) < 0
                    || now.tv_sec - start.tv_sec >= 5) break;
                ssize_t n = sendfile(fd, STDIN_FILENO, &offset, (size_t)(c->size - offset));
                if (n == 0) break;
                if (n < 0) {
                    if (errno == EINTR) continue;
                    if (errno != EAGAIN && errno != EWOULDBLOCK) break;
                    struct pollfd p = {.fd = fd, .events = POLLOUT};
                    if (poll(&p, 1, 200) < 0 && errno != EINTR) break;
                }
            }
        }
    }
    close(fd);
}
static void cancelled(void *data, struct ext_data_control_source_v1 *source) {
    (void)source;
    ((struct clipboard *)data)->cancelled = true;
}
static const struct ext_data_control_source_v1_listener source_listener = {
    .send = send_text, .cancelled = cancelled
};

static int own_selection(int fd, off_t size) {
    /* The source remains alive only to serve the explicitly exported
     * selection, and dies on replacement, compositor loss or service stop.
     * Report success only after the actual compositor processed the request. */
    int ready[2];
    if (pipe2(ready, O_CLOEXEC) < 0) return 3;
    pid_t pid = fork();
    if (pid < 0) return 3;
    if (pid > 0) {
        close(ready[1]); close(fd);
        char result = 0;
        ssize_t n;
        do { n = read(ready[0], &result, 1); } while (n < 0 && errno == EINTR);
        close(ready[0]);
        if (n == 1 && result == '1') return 0;
        (void)kill(pid, SIGKILL);
        (void)waitpid(pid, NULL, 0);
        return 3;
    }
    close(ready[0]);
    struct clipboard c = {.size = size};
    struct ext_data_control_device_v1 *device = connect_display(&c, fd);
    if (!device) _exit(3);
    struct ext_data_control_source_v1 *source = ext_data_control_manager_v1_create_data_source(c.manager);
    if (!source || ext_data_control_source_v1_add_listener(source, &source_listener, &c) < 0)
        _exit(3);
    for (unsigned i = 0; i < sizeof types / sizeof types[0]; i++)
        ext_data_control_source_v1_offer(source, types[i]);
    ext_data_control_device_v1_set_selection(device, source);
    if (wl_display_roundtrip(c.display) < 0 || c.failed || c.cancelled
        || write(ready[1], "1", 1) != 1) _exit(3);
    close(ready[1]);
    while (!c.failed && !c.cancelled && wl_display_dispatch(c.display) >= 0) {}
    wl_display_disconnect(c.display);
    _exit(0);
}

int main(int argc, char **argv) {
    if (argc != 3 || (strcmp(argv[1], "read") && strcmp(argv[1], "write"))) return 3;
    char *end;
    errno = 0;
    long n = strtol(argv[2], &end, 10);
    if (errno || !*argv[2] || *end || n < 3 || n > INT_MAX || !authorized((int)n)) return 3;
    int fd = (int)n;
    signal(SIGPIPE, SIG_IGN);
    if (!strcmp(argv[1], "write")) {
        struct stat st;
        int seals = fcntl(STDIN_FILENO, F_GET_SEALS);
        if (fstat(STDIN_FILENO, &st) < 0 || !S_ISREG(st.st_mode)
            || st.st_size <= 0 || st.st_size > LIMIT || seals < 0
            || (seals & (F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK)) !=
                        (F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK))
            return 3;
        return own_selection(fd, st.st_size);
    }
    struct clipboard c = {0};
    int result = connect_display(&c, fd) ? receive_text(&c) : 5;
    if (c.display) wl_display_disconnect(c.display);
    return result;
}

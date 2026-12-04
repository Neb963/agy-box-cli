/* Synthetic static container workload. No host data or external services. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

static int port(const char *text) {
    char *end;
    long n = strtol(text, &end, 10);
    if (*end || n < 1 || n > 65535) exit(2);
    return (int)n;
}
static int resolve(const char *host, struct in_addr *address) {
    struct addrinfo hints = {0}, *out = NULL;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    int rc = getaddrinfo(host, NULL, &hints, &out);
    if (rc) return -1;
    *address = ((struct sockaddr_in *)out->ai_addr)->sin_addr;
    freeaddrinfo(out);
    return 0;
}
static int fetch(const char *host, const char *service, const char *expected) {
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port(service));
    if (resolve(host, &addr.sin_addr)) return 1;
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return 1;
    struct timeval limit = {3, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit));
    char buf[128] = {0};
    size_t n = 0;
    if (!connect(fd, (struct sockaddr *)&addr, sizeof(addr))) {
        while (n < sizeof(buf)-1) {
            ssize_t count = recv(fd, buf+n, 1, 0);
            if (count != 1) break;
            if (buf[n++] == '\n') break;
        }
    }
    close(fd);
    if (!expected) return n ? 1 : 0;
    size_t len = strlen(expected);
    if (n != len+1 || buf[n-1] != '\n' || memcmp(buf, expected, len)) {
        fprintf(stderr, "synthetic TCP response mismatch (received %zu bytes)\n", n);
        return 1;
    }
    return 0;
}
static int serve(const char *service, const char *message) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), one = 1;
    if (fd < 0) return 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port(service));
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) || listen(fd, 16)) {
        perror("synthetic listen");
        return 1;
    }
    for (;;) {
        int client = accept4(fd, NULL, NULL, SOCK_CLOEXEC);
        if (client < 0) {
            if (errno == EINTR) continue;
            return 1;
        }
        dprintf(client, "%s\n", message);
        close(client);
    }
}
int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc == 2 && !strcmp(argv[1], "version")) {
        puts("p13-static-fixture");
        return 0;
    }
    if (argc == 5 && !strcmp(argv[1], "fetch"))
        return fetch(argv[2], argv[3], argv[4]);
    if (argc == 4 && !strcmp(argv[1], "deny"))
        return fetch(argv[2], argv[3], NULL);
    if (argc == 4 && !strcmp(argv[1], "resolve")) {
        struct in_addr actual, expected;
        if (inet_pton(AF_INET, argv[3], &expected) != 1) return 2;
        return resolve(argv[2], &actual) || actual.s_addr != expected.s_addr;
    }
    if (argc == 3 && !strcmp(argv[1], "deny-dns")) {
        struct in_addr address;
        return resolve(argv[2], &address) == 0;
    }
    if (argc == 4 && !strcmp(argv[1], "serve"))
        return serve(argv[2], argv[3]);
    if (argc == 4 && !strcmp(argv[1], "udp")) {
        struct sockaddr_in addr = {0};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port(argv[3]));
        if (inet_pton(AF_INET, argv[2], &addr.sin_addr) != 1) return 2;
        int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return 1;
        if (sendto(fd, "p13-udp", 7, 0, (struct sockaddr *)&addr, sizeof(addr)) < 0
            && errno != EPERM && errno != EACCES && errno != ENETUNREACH) return 1;
        close(fd);
        return 0;
    }
    if (argc == 3 && !strcmp(argv[1], "write")) {
        umask(0002);
        int fd = open(argv[2], O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0666);
        if (fd < 0) { perror("synthetic shared write"); return 1; }
        const char text[] = "rootless container\n";
        int rc = write(fd, text, sizeof(text)-1) != sizeof(text)-1 || fsync(fd);
        close(fd);
        return rc;
    }
    return 2;
}

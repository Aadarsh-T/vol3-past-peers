/* Benign traffic generator for the memory sample.
 *   netdemo serve [IP@]PORT...            TCP+UDP echo server on every port
 *   netdemo tcp IP PORT BYTES HOLD   connect, exchange BYTES, hold HOLD seconds, close
 *   netdemo udpstream IP PORT BYTES  ten bytes and their reply every second
 *   netdemo burst IP PORT HOSTS TIMES
 *   netdemo udp IP PORT BYTES        one datagram and its reply */
#include <arpa/inet.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>
static struct sockaddr_in6 addr(const char *ip, int port) {
    struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons(port)};
    char b[80]; snprintf(b, sizeof b, strchr(ip, ':') ? "%s" : "::ffff:%s", ip);
    if (inet_pton(AF_INET6, b, &a.sin6_addr) != 1) { fprintf(stderr, "bad ip %s\n", ip); exit(2); }
    return a;
}
int main(int c, char **v) {
    char buf[4096]; memset(buf, 'A', sizeof buf);
    if (c > 2 && !strcmp(v[1], "serve")) {
        struct pollfd p[256]; int n = 0, listeners, one = 1;
        for (int i = 2; i < c; i++) for (int t = 0; t < 2; t++) {
            int s = socket(AF_INET6, t ? SOCK_DGRAM : SOCK_STREAM, 0);
            char ip[80] = "::"; const char *at = strchr(v[i], '@');
            if (at) snprintf(ip, sizeof ip, "%.*s", (int)(at - v[i]), v[i]);
            struct sockaddr_in6 a = addr(ip, atoi(at ? at + 1 : v[i]));
            setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
            if (bind(s, (void *)&a, sizeof a)) { perror("bind"); return 1; }
            if (!t) listen(s, 16);
            p[n++] = (struct pollfd){s, POLLIN, t};
        }
        listeners = n;
        for (;;) {
            poll(p, n, -1);
            for (int i = 0; i < n; i++) if (p[i].revents) {
                if (i >= listeners) {
                    ssize_t r = read(p[i].fd, buf, sizeof buf);
                    if (r <= 0) { close(p[i].fd); p[i--] = p[--n]; } else if (write(p[i].fd, buf, r) < 0) {}
                } else {
                    int ty; socklen_t l = sizeof ty; getsockopt(p[i].fd, SOL_SOCKET, SO_TYPE, &ty, &l);
                    if (ty == SOCK_STREAM) { int f = accept(p[i].fd, 0, 0); if (f >= 0 && n < 256) p[n++] = (struct pollfd){f, POLLIN, 0}; }
                    else { struct sockaddr_in6 a; l = sizeof a; ssize_t r = recvfrom(p[i].fd, buf, sizeof buf, 0, (void *)&a, &l); if (r > 0) sendto(p[i].fd, buf, r, 0, (void *)&a, l); }
                }
            }
        }
    }
    if (c < 5) return 2;
    if (!strcmp(v[1], "burst")) { /* HOSTS hosts from IP upwards, TIMES connections to each */
        struct in_addr ip; inet_aton(v[2], &ip);
        for (int t = 0; t < (c > 5 ? atoi(v[5]) : 1); t++) for (int h = 0; h < atoi(v[4]); h++) {
            struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(atoi(v[3])), .sin_addr.s_addr = htonl(ntohl(ip.s_addr) + h)};
            int s = socket(AF_INET, SOCK_STREAM, 0);
            if (connect(s, (void *)&a, sizeof a)) { perror("burst"); return 1; }
            if (write(s, buf, 64) < 0 || read(s, buf, 64) <= 0) return 1;
            close(s);
        }
        return 0;
    }
    int stream = !strcmp(v[1], "udpstream"), udp = stream || !strcmp(v[1], "udp"), want = atoi(v[4]), got = 0;
    int s = socket(AF_INET6, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
    struct sockaddr_in6 a = addr(v[2], atoi(v[3]));
    struct timeval tv = {c > 5 && atoi(v[5]) > 1000 ? 1000 : 5, 0}; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    if (connect(s, (void *)&a, sizeof a)) { perror(v[2]); return 1; }
    while (got < want) {
        int k = stream ? 10 : want - got > 1024 ? 1024 : want - got;
        if (write(s, buf, k) < 0) return 1;
        ssize_t r = read(s, buf, k); if (r <= 0) return 1; got += r;
        if (stream) sleep(1);
    }
    if (c > 5) sleep(atoi(v[5]));
    close(s); return 0;
}

/* netfile_probe.c: helper for test_netfile.py. Runs inside a throwaway container, never the host.
 *
 *   netfile_probe tcp IP PORT        non-blocking-free TCP connect; prints ret and errno
 *   netfile_probe dns IP NAME        one UDP DNS query sent with sendto(), no connect
 *   netfile_probe dnsconn IP NAME    connect() the UDP socket, then send() the query
 *   netfile_probe openflood N PATH   open and close PATH N times
 *   netfile_probe listen PORT        bind and listen on 127.0.0.1:PORT
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void result(const char *what, int ret)
{
    printf("test=%s ret=%d errno=%d\n", what, ret, ret < 0 ? errno : 0);
}

static int query(unsigned char *out, const char *name)
{
    unsigned char *p = out;
    const char *s = name;

    memset(out, 0, 12);
    out[0] = 0x12;
    out[1] = 0x34;
    out[2] = 0x01;   /* recursion desired */
    out[5] = 1;      /* one question */
    p += 12;
    while (*s) {
        const char *dot = strchr(s, '.');
        size_t n = dot ? (size_t)(dot - s) : strlen(s);

        *p++ = n;
        memcpy(p, s, n);
        p += n;
        s += n + (dot ? 1 : 0);
    }
    *p++ = 0;
    *p++ = 0;
    *p++ = 1;   /* type A */
    *p++ = 0;
    *p++ = 1;   /* class IN */
    return p - out;
}

static void addr_of(struct sockaddr_in *a, const char *ip, int port)
{
    memset(a, 0, sizeof(*a));
    a->sin_family = AF_INET;
    a->sin_port = htons(port);
    inet_pton(AF_INET, ip, &a->sin_addr);
}

int main(int argc, char **argv)
{
    struct sockaddr_in a;
    unsigned char q[512];
    int fd, i, n;

    if (argc >= 4 && !strcmp(argv[1], "tcp")) {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        addr_of(&a, argv[2], atoi(argv[3]));
        result("tcp_connect", connect(fd, (struct sockaddr *)&a, sizeof(a)));
        close(fd);
    } else if (argc >= 4 && !strcmp(argv[1], "dns")) {
        fd = socket(AF_INET, SOCK_DGRAM, 0);
        addr_of(&a, argv[2], 53);
        n = query(q, argv[3]);
        result("dns_sendto", sendto(fd, q, n, 0, (struct sockaddr *)&a, sizeof(a)));
        close(fd);
    } else if (argc >= 4 && !strcmp(argv[1], "dnsconn")) {
        fd = socket(AF_INET, SOCK_DGRAM, 0);
        addr_of(&a, argv[2], 53);
        n = query(q, argv[3]);
        result("dns_connect", connect(fd, (struct sockaddr *)&a, sizeof(a)));
        result("dns_send", send(fd, q, n, 0));
        close(fd);
    } else if (argc >= 4 && !strcmp(argv[1], "openflood")) {
        int count = atoi(argv[2]);

        for (i = 0; i < count; i++) {
            fd = open(argv[3], O_RDONLY);
            if (fd >= 0)
                close(fd);
        }
        printf("test=openflood ret=0 errno=0\n");
    } else if (argc >= 3 && !strcmp(argv[1], "listen")) {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        addr_of(&a, "127.0.0.1", atoi(argv[2]));
        result("bind", bind(fd, (struct sockaddr *)&a, sizeof(a)));
        result("listen", listen(fd, 4));
        close(fd);
    } else {
        fprintf(stderr, "usage: see the header of netfile_probe.c\n");
        return 2;
    }
    return 0;
}

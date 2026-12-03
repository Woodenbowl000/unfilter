/*
 * Unfilter native helper: the "fake packet" trick.
 *
 * The decoy bytes are placed in a page that is handed to the kernel zero-copy (vmsplice + splice), and
 * sent with a low TTL: the filter (a few hops away) sees the decoy, but it expires before the server.
 * Once it has left, the same page is overwritten with the real bytes and the TTL restored. The server
 * never acknowledged that range, so the kernel retransmits it, reading the page again: now the real data.
 * Same idea as ByeDPI's Linux "fake" method.
 */
#define _GNU_SOURCE
#include <jni.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

static int set_ttl(int fd, int ttl)
{
    int a = setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl));
    int b = setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &ttl, sizeof(ttl));
    return (a == 0 || b == 0) ? 0 : -1;
}

/* Waits (up to ~50 ms) until the kernel has put everything queued on the wire. */
static void wait_sent(int fd)
{
    for (int i = 0; i < 500; i++) {
        struct tcp_info ti;
        socklen_t len = sizeof(ti);
        memset(&ti, 0, sizeof(ti));
        if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &len) < 0)
            return;
        if (len < offsetof(struct tcp_info, tcpi_notsent_bytes) + sizeof(ti.tcpi_notsent_bytes)) {
            usleep(5000); /* old kernel: can't tell, give it a moment */
            return;
        }
        if (ti.tcpi_notsent_bytes == 0)
            return;
        usleep(100);
    }
}

JNIEXPORT jint JNICALL
Java_com_unfilter_app_core_Native_sendFake(JNIEnv *env, jclass cls, jint fd, jbyteArray jfake,
                                           jbyteArray jreal, jint ttl, jint def_ttl)
{
    jsize len = (*env)->GetArrayLength(env, jreal);
    if (len <= 0 || (*env)->GetArrayLength(env, jfake) != len)
        return -EINVAL;

    int fds[2];
    if (pipe(fds) < 0)
        return -errno;

    jint result;
    char *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if (p == MAP_FAILED) {
        result = -errno;
        goto out_pipe;
    }

    (*env)->GetByteArrayRegion(env, jfake, 0, len, (jbyte *)p);
    if (set_ttl(fd, ttl) < 0) {
        result = -errno;
        goto out_map;
    }

    struct iovec v = { .iov_base = p, .iov_len = len };
    ssize_t n = vmsplice(fds[1], &v, 1, SPLICE_F_GIFT);
    if (n == len)
        n = splice(fds[0], NULL, fd, NULL, len, 0);
    result = n < 0 ? -errno : (jint)n;

    wait_sent(fd);
    (*env)->GetByteArrayRegion(env, jreal, 0, len, (jbyte *)p);
    set_ttl(fd, def_ttl);

out_map:
    munmap(p, len);
out_pipe:
    close(fds[0]);
    close(fds[1]);
    return result;
}

JNIEXPORT jint JNICALL
Java_com_unfilter_app_core_Native_getTtl(JNIEnv *env, jclass cls, jint fd)
{
    int ttl = 0;
    socklen_t len = sizeof(ttl);
    if (getsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, &len) < 0 || ttl <= 0 || ttl > 255)
        return 64;
    return ttl;
}

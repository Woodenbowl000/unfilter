/*
 * Unfilter native helper: the "fake packet" trick.
 *
 * The decoy bytes are placed in a page that is handed to the kernel zero-copy (vmsplice + splice), and
 * sent with a low TTL: the filter (a few hops away) sees the decoy, but it expires before the server.
 * Once it has left, the same page is overwritten with the real bytes and the TTL restored. The server
 * never acknowledged that range, so the kernel retransmits it, reading the page again: now the real data.
 * Same idea as ByeDPI's Linux "fake" method.
 *
 * Optionally the decoy also carries a TCP MD5 signature option (RFC 2385). Servers that never agreed to
 * MD5 drop such segments, so the decoy can travel the full distance (past any filter) without the TTL
 * having to be tuned to die between the filter and the server.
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

/* Adds (on) or removes the MD5 signature key for the connected peer. */
static int set_md5(int fd, int on)
{
    struct tcp_md5sig md5;
    memset(&md5, 0, sizeof(md5));
    socklen_t alen = sizeof(md5.tcpm_addr);
    if (getpeername(fd, (struct sockaddr *)&md5.tcpm_addr, &alen) < 0)
        return -1;
    md5.tcpm_keylen = on ? 5 : 0;
    return setsockopt(fd, IPPROTO_TCP, TCP_MD5SIG, &md5, sizeof(md5));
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
                                           jbyteArray jreal, jint ttl, jint def_ttl, jboolean md5)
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
    /* Without the signature the decoy would reach the server: refuse before sending anything */
    if (md5 && set_md5(fd, 1) < 0) {
        result = -errno;
        goto out_map;
    }
    if (set_ttl(fd, ttl) < 0) {
        result = -errno;
        if (md5)
            set_md5(fd, 0);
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
    if (md5)
        set_md5(fd, 0); /* the retransmission of the real bytes goes out unsigned */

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

/* Whether this kernel lets apps set TCP MD5 keys (CONFIG_TCP_MD5SIG). */
JNIEXPORT jboolean JNICALL
Java_com_unfilter_app_core_Native_md5Supported(JNIEnv *env, jclass cls)
{
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0)
        return JNI_FALSE;
    struct tcp_md5sig md5;
    memset(&md5, 0, sizeof(md5));
    struct sockaddr_in6 *a = (struct sockaddr_in6 *)&md5.tcpm_addr;
    a->sin6_family = AF_INET6;
    a->sin6_addr.s6_addr[10] = 0xff; /* ::ffff:127.0.0.1 */
    a->sin6_addr.s6_addr[11] = 0xff;
    a->sin6_addr.s6_addr[12] = 127;
    a->sin6_addr.s6_addr[15] = 1;
    md5.tcpm_keylen = 5;
    int ok = setsockopt(fd, IPPROTO_TCP, TCP_MD5SIG, &md5, sizeof(md5)) == 0;
    close(fd);
    return ok ? JNI_TRUE : JNI_FALSE;
}

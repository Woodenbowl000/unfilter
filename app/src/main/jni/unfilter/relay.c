/*
 * Unfilter native relay: once a connection's first packet has been sent (with whatever trick), the two
 * sockets are handed here and bytes are moved between them by one epoll thread with splice(): socket ->
 * pipe -> socket entirely inside the kernel, never copied into user space. One thread serves every
 * connection, so idle connections cost two pipes and a small struct instead of two Java threads.
 *
 * Rules:
 *  - a direction only reads its source when its pipe is empty, so a full pipe can never be confused
 *    with "no data" (both give EAGAIN), and backpressure is natural: a slow reader stops the writer;
 *  - EOF on a source is passed on as shutdown(SHUT_WR) once the pipe has drained (half-close works);
 *  - errors (e.g. a reset) close both sides, like the Java relay did;
 *  - a connection that is half-closed and silent for HALF_CLOSED_IDLE_MS is closed; fully open idle
 *    connections are kept forever (push notifications, chat apps).
 */
#define _GNU_SOURCE
#include <jni.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>

#define HALF_CLOSED_IDLE_MS (5 * 60 * 1000)

typedef struct {
    int src, dst;
    int pipe[2];
    size_t pending;  /* bytes in the pipe */
    size_t cap;      /* pipe capacity */
    int eof;         /* source said EOF */
    int shut;        /* EOF passed on to dst */
} dir_t;

typedef struct conn {
    int fd[2];        /* 0 = app side, 1 = server side */
    uint32_t mask[2]; /* current epoll interest per fd; 0xffffffff = not registered */
    dir_t d[2];       /* d[0]: app -> server, d[1]: server -> app */
    int64_t last;     /* last activity, ms */
    int dead;         /* closed during the current batch of events; freed after it */
    struct conn *prev, *next, *next_dead;
} conn_t;

typedef struct {
    int ep, wake;
    pthread_t th;
    pthread_mutex_t mu;
    conn_t *head;
    atomic_int stop;
    atomic_llong up, down;
    atomic_int active;
} relay_t;

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void conn_free(relay_t *r, conn_t *c)
{
    for (int s = 0; s < 2; s++) {
        if (c->mask[s] != 0xffffffffu)
            epoll_ctl(r->ep, EPOLL_CTL_DEL, c->fd[s], NULL);
        close(c->fd[s]);
        close(c->d[s].pipe[0]);
        close(c->d[s].pipe[1]);
    }
    if (c->prev) c->prev->next = c->next; else r->head = c->next;
    if (c->next) c->next->prev = c->prev;
    atomic_fetch_sub(&r->active, 1);
    free(c);
}

/* Moves what it can in one direction. Returns -1 on a fatal error (close the connection). */
static int pump(relay_t *r, conn_t *c, int which)
{
    dir_t *d = &c->d[which];
    for (;;) {
        if (d->pending > 0) {
            ssize_t n = splice(d->pipe[0], NULL, d->dst, NULL, d->pending, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
            if (n > 0) {
                d->pending -= (size_t)n;
                atomic_fetch_add(which == 0 ? &r->up : &r->down, n);
                c->last = now_ms();
                continue;
            }
            if (n < 0 && (errno == EAGAIN || errno == EINTR))
                return 0; /* wait until dst is writable */
            return -1;
        }
        if (d->eof) {
            if (!d->shut) {
                shutdown(d->dst, SHUT_WR);
                d->shut = 1;
            }
            return 0;
        }
        ssize_t n = splice(d->src, NULL, d->pipe[1], NULL, d->cap, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
        if (n > 0) {
            d->pending = (size_t)n;
            c->last = now_ms();
            continue;
        }
        if (n == 0) {
            d->eof = 1;
            continue;
        }
        if (errno == EAGAIN || errno == EINTR)
            return 0; /* pipe is empty, so this means the source has nothing yet */
        return -1;
    }
}

/* Re-arms epoll for both sockets from the directions' state. */
static void rearm(relay_t *r, conn_t *c)
{
    for (int s = 0; s < 2; s++) {
        if (c->mask[s] == 0xffffffffu)
            continue; /* dropped after a hang-up; driven by the other side from now on */
        uint32_t m = 0;
        if (!c->d[s].eof && c->d[s].pending == 0)
            m |= EPOLLIN;  /* this socket is the source of d[s] */
        if (c->d[1 - s].pending > 0)
            m |= EPOLLOUT; /* and the destination of d[1-s] */
        if (m != c->mask[s]) {
            struct epoll_event ev = { .events = m, .data.u64 = (uint64_t)(uintptr_t)c | (uint64_t)s };
            epoll_ctl(r->ep, EPOLL_CTL_MOD, c->fd[s], &ev);
            c->mask[s] = m;
        }
    }
}

static int finished(conn_t *c)
{
    return c->d[0].shut && c->d[1].shut;
}

static void *loop(void *arg)
{
    relay_t *r = arg;
    struct epoll_event evs[128];
    int64_t last_sweep = now_ms();
    while (!atomic_load(&r->stop)) {
        int n = epoll_wait(r->ep, evs, 128, 10000);
        pthread_mutex_lock(&r->mu);
        conn_t *dead = NULL;
        for (int i = 0; i < n; i++) {
            if (evs[i].data.u64 == 0) { /* wake-up */
                uint64_t v;
                (void)!read(r->wake, &v, sizeof(v));
                continue;
            }
            conn_t *c = (conn_t *)(uintptr_t)(evs[i].data.u64 & ~(uint64_t)1);
            int s = (int)(evs[i].data.u64 & 1);
            uint32_t e = evs[i].events;
            if (c->dead)
                continue; /* closed earlier in this batch */
            int bad = (e & EPOLLERR) != 0;
            if (!bad && (e & (EPOLLIN | EPOLLHUP)) && pump(r, c, s) < 0) bad = 1;          /* read side */
            if (!bad && (e & (EPOLLOUT | EPOLLHUP)) && pump(r, c, 1 - s) < 0) bad = 1;     /* write side */
            /* Progress in one direction may unblock the other (pipe drained -> read more) */
            if (!bad && pump(r, c, 0) < 0) bad = 1;
            if (!bad && pump(r, c, 1) < 0) bad = 1;
            if (bad || finished(c)) {
                c->dead = 1;
                c->next_dead = dead;
                dead = c;
                continue;
            }
            if (e & EPOLLHUP) {
                /* Hang-up is reported forever: stop listening to this socket; whatever is still
                 * buffered in it is read when the other side makes room */
                epoll_ctl(r->ep, EPOLL_CTL_DEL, c->fd[s], NULL);
                c->mask[s] = 0xffffffffu;
            }
            rearm(r, c);
        }
        while (dead) {
            conn_t *next = dead->next_dead;
            conn_free(r, dead);
            dead = next;
        }
        int64_t t = now_ms();
        if (t - last_sweep > 10000) {
            last_sweep = t;
            for (conn_t *c = r->head, *next; c; c = next) {
                next = c->next;
                int half = c->d[0].eof || c->d[1].eof;
                if (half && t - c->last > HALF_CLOSED_IDLE_MS)
                    conn_free(r, c);
            }
        }
        pthread_mutex_unlock(&r->mu);
    }
    return NULL;
}

static int make_pipe(dir_t *d)
{
    if (pipe2(d->pipe, O_NONBLOCK | O_CLOEXEC) < 0)
        return -1;
    /* Default size (64 KB): larger pipes would hit the per-user pipe page limit with many connections */
    int got = fcntl(d->pipe[1], F_GETPIPE_SZ);
    d->cap = got > 0 ? (size_t)got : 65536;
    return 0;
}

JNIEXPORT jlong JNICALL
Java_com_unfilter_app_core_Native_relayCreate(JNIEnv *env, jclass cls)
{
    signal(SIGPIPE, SIG_IGN); /* writes to a reset socket must fail with EPIPE, not kill us (Android ignores it already) */
    relay_t *r = calloc(1, sizeof(*r));
    if (!r)
        return 0;
    r->ep = epoll_create1(EPOLL_CLOEXEC);
    r->wake = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    pthread_mutex_init(&r->mu, NULL);
    struct epoll_event ev = { .events = EPOLLIN, .data.u64 = 0 };
    if (r->ep < 0 || r->wake < 0 || epoll_ctl(r->ep, EPOLL_CTL_ADD, r->wake, &ev) < 0 ||
        pthread_create(&r->th, NULL, loop, r) != 0) {
        if (r->ep >= 0) close(r->ep);
        if (r->wake >= 0) close(r->wake);
        free(r);
        return 0;
    }
    pthread_setname_np(r->th, "unfilter-relay");
    return (jlong)(uintptr_t)r;
}

/* Takes ownership of both descriptors (closes them on failure too). Returns 0 or -errno. */
JNIEXPORT jint JNICALL
Java_com_unfilter_app_core_Native_relayAdd(JNIEnv *env, jclass cls, jlong h, jint app_fd, jint server_fd)
{
    relay_t *r = (relay_t *)(uintptr_t)h;
    conn_t *c = calloc(1, sizeof(*c));
    if (!c) {
        close(app_fd);
        close(server_fd);
        return -ENOMEM;
    }
    c->fd[0] = app_fd;
    c->fd[1] = server_fd;
    c->d[0].pipe[0] = c->d[0].pipe[1] = c->d[1].pipe[0] = c->d[1].pipe[1] = -1;
    int err = 0;
    for (int s = 0; s < 2 && !err; s++) {
        int fl = fcntl(c->fd[s], F_GETFL);
        if (fl < 0 || fcntl(c->fd[s], F_SETFL, fl | O_NONBLOCK) < 0 || make_pipe(&c->d[s]) < 0)
            err = errno ? errno : EIO;
    }
    if (err) {
        for (int s = 0; s < 2; s++) {
            close(c->fd[s]);
            if (c->d[s].pipe[0] >= 0) close(c->d[s].pipe[0]);
            if (c->d[s].pipe[1] >= 0) close(c->d[s].pipe[1]);
        }
        free(c);
        return -err;
    }
    c->d[0].src = c->fd[0]; c->d[0].dst = c->fd[1];
    c->d[1].src = c->fd[1]; c->d[1].dst = c->fd[0];
    c->last = now_ms();

    pthread_mutex_lock(&r->mu);
    c->next = r->head;
    if (r->head) r->head->prev = c;
    r->head = c;
    atomic_fetch_add(&r->active, 1);
    for (int s = 0; s < 2; s++) {
        c->mask[s] = EPOLLIN;
        struct epoll_event ev = { .events = EPOLLIN, .data.u64 = (uint64_t)(uintptr_t)c | (uint64_t)s };
        if (epoll_ctl(r->ep, EPOLL_CTL_ADD, c->fd[s], &ev) < 0) {
            err = errno;
            c->mask[s] = 0xffffffffu;
        }
    }
    if (err)
        conn_free(r, c);
    pthread_mutex_unlock(&r->mu);
    return err ? -err : 0;
}

JNIEXPORT jlongArray JNICALL
Java_com_unfilter_app_core_Native_relayStats(JNIEnv *env, jclass cls, jlong h)
{
    relay_t *r = (relay_t *)(uintptr_t)h;
    jlong v[3] = { atomic_load(&r->up), atomic_load(&r->down), atomic_load(&r->active) };
    jlongArray a = (*env)->NewLongArray(env, 3);
    if (a)
        (*env)->SetLongArrayRegion(env, a, 0, 3, v);
    return a;
}

JNIEXPORT void JNICALL
Java_com_unfilter_app_core_Native_relayDestroy(JNIEnv *env, jclass cls, jlong h)
{
    relay_t *r = (relay_t *)(uintptr_t)h;
    atomic_store(&r->stop, 1);
    uint64_t one = 1;
    (void)!write(r->wake, &one, sizeof(one));
    pthread_join(r->th, NULL);
    pthread_mutex_lock(&r->mu);
    while (r->head)
        conn_free(r, r->head);
    pthread_mutex_unlock(&r->mu);
    close(r->ep);
    close(r->wake);
    pthread_mutex_destroy(&r->mu);
    free(r);
}

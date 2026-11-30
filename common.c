#include "common.h"
#include <openssl/err.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netdb.h>

/* ------------------------------------------------------------------ */
/* connection layer                                                    */
/* ------------------------------------------------------------------ */
void conn_init(conn_t *c, int fd)
{
    memset(c, 0, sizeof *c);
    c->fd = fd;
}

void conn_close(conn_t *c)
{
    if (c->ssl) {
        SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->fd >= 0) close(c->fd);
    c->fd = -1;
}

static ssize_t raw_read(conn_t *c, void *p, size_t n)
{
    for (;;) {
        ssize_t r;
        if (c->ssl) {
            int k = SSL_read(c->ssl, p, (int)n);
            r = (k > 0) ? k : -1;
            if (k <= 0) {
                int e = SSL_get_error(c->ssl, k);
                if (e == SSL_ERROR_WANT_READ) continue;
                return -1;
            }
        } else {
            r = read(c->fd, p, n);
            if (r < 0 && errno == EINTR) continue;
            if (r == 0) return -1;
        }
        return r;
    }
}

int conn_write_all(conn_t *c, const void *data, size_t n)
{
    const char *p = data;
    while (n > 0) {
        ssize_t w;
        if (c->ssl) {
            int k = SSL_write(c->ssl, p, (int)n);
            if (k <= 0) return -1;
            w = k;
        } else {
            w = write(c->fd, p, n);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) return -1;
        }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

int conn_printf(conn_t *c, const char *fmt, ...)
{
    char tmp[4096];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    if (n < 0) return -1;
    if ((size_t)n >= sizeof tmp) n = (int)sizeof tmp - 1;
    return conn_write_all(c, tmp, (size_t)n);
}

static int fill(conn_t *c)
{
    ssize_t r = raw_read(c, c->buf, sizeof c->buf);
    if (r <= 0) return -1;
    c->pos = 0;
    c->len = (size_t)r;
    return 0;
}

int conn_readline(conn_t *c, char *out, size_t max)
{
    size_t n = 0;
    for (;;) {
        if (c->pos >= c->len && fill(c) < 0) return -1;
        char ch = c->buf[c->pos++];
        if (ch == '\n') break;
        if (n + 1 < max) out[n++] = ch;     /* silently truncate overlong lines */
    }
    while (n > 0 && out[n - 1] == '\r') n--;
    out[n] = 0;
    return (int)n;
}

int conn_read_exact(conn_t *c, void *out, size_t n)
{
    char *p = out;
    while (n > 0) {
        if (c->pos >= c->len && fill(c) < 0) return -1;
        size_t avail = c->len - c->pos;
        size_t k = avail < n ? avail : n;
        memcpy(p, c->buf + c->pos, k);
        c->pos += k;
        p += k;
        n -= k;
    }
    return 0;
}

/* Send text as SMTP DATA: LF -> CRLF, dot-stuffing, terminator ".\r\n" */
int conn_send_text(conn_t *c, const char *text, size_t len)
{
    char *out = malloc(len * 3 + 16);
    if (!out) return -1;
    size_t o = 0;
    int bol = 1;
    for (size_t i = 0; i < len; i++) {
        char ch = text[i];
        if (bol && ch == '.') out[o++] = '.';
        bol = 0;
        if (ch == '\n') { out[o++] = '\r'; out[o++] = '\n'; bol = 1; }
        else if (ch == '\r') { /* drop stray CR */ }
        else out[o++] = ch;
    }
    if (!bol) { out[o++] = '\r'; out[o++] = '\n'; }
    out[o++] = '.'; out[o++] = '\r'; out[o++] = '\n';
    int rc = conn_write_all(c, out, o);
    free(out);
    return rc;
}

int tcp_connect(const char *host, int port)
{
    char ps[16];
    snprintf(ps, sizeof ps, "%d", port);
    struct addrinfo hints, *res, *rp;
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    if (getaddrinfo(host, ps, &hints, &res) != 0) return -1;
    int fd = -1;
    for (rp = res; rp; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv = { 15, 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

/* ------------------------------------------------------------------ */
/* TLS                                                                 */
/* ------------------------------------------------------------------ */
SSL_CTX *tls_server_ctx(const char *cert, const char *key)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return NULL;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (SSL_CTX_use_certificate_file(ctx, cert, SSL_FILETYPE_PEM) <= 0 ||
        SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) <= 0 ||
        !SSL_CTX_check_private_key(ctx)) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

SSL_CTX *tls_client_ctx(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return NULL;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    /* Demo: self-signed certificates, so peer verification is disabled.
     * For production: SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL) + CA file. */
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    return ctx;
}

int conn_tls_accept(conn_t *c, SSL_CTX *ctx)
{
    c->pos = c->len = 0;
    c->ssl = SSL_new(ctx);
    if (!c->ssl) return -1;
    SSL_set_fd(c->ssl, c->fd);
    if (SSL_accept(c->ssl) <= 0) {
        SSL_free(c->ssl);
        c->ssl = NULL;
        return -1;
    }
    return 0;
}

int conn_tls_connect(conn_t *c, SSL_CTX *ctx)
{
    c->pos = c->len = 0;
    c->ssl = SSL_new(ctx);
    if (!c->ssl) return -1;
    SSL_set_fd(c->ssl, c->fd);
    if (SSL_connect(c->ssl) <= 0) {
        SSL_free(c->ssl);
        c->ssl = NULL;
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* misc                                                                */
/* ------------------------------------------------------------------ */
void trim(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = 0;
    size_t i = 0;
    while (s[i] && isspace((unsigned char)s[i])) i++;
    if (i) memmove(s, s + i, strlen(s + i) + 1);
}

static int addr_char_ok(char ch)
{
    return isalnum((unsigned char)ch) || ch == '.' || ch == '_' || ch == '-';
}

/* user#domain : exactly one '#', both parts [A-Za-z0-9._-], '@' is rejected */
int valid_addr(const char *a, char *user, char *domain)
{
    const char *h = strchr(a, '#');
    if (!h || strchr(h + 1, '#')) return 0;
    size_t ul = (size_t)(h - a), dl = strlen(h + 1);
    if (ul < 1 || ul > 63 || dl < 1 || dl > 127) return 0;
    for (size_t i = 0; i < ul; i++) if (!addr_char_ok(a[i])) return 0;
    for (size_t i = 0; i < dl; i++) if (!addr_char_ok(h[1 + i])) return 0;
    if (user) {
        for (size_t i = 0; i < ul; i++) user[i] = (char)tolower((unsigned char)a[i]);
        user[ul] = 0;
    }
    if (domain) {
        for (size_t i = 0; i < dl; i++) domain[i] = (char)tolower((unsigned char)h[1 + i]);
        domain[dl] = 0;
    }
    return 1;
}

void sanitize_name(char *s)
{
    size_t n = strlen(s);
    if (n > 100) { s[100] = 0; n = 100; }
    for (size_t i = 0; i < n; i++)
        if (!addr_char_ok(s[i])) s[i] = '_';
    if (s[0] == '.') s[0] = '_';
    if (!s[0]) strcpy(s, "unnamed");
}

int mkpath(const char *path)
{
    char tmp[1024];
    snprintf(tmp, sizeof tmp, "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = 0;
            mkdir(tmp, 0755);
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) < 0 && errno != EEXIST) return -1;
    return 0;
}

int copy_file(const char *src, const char *dst)
{
    FILE *in = fopen(src, "rb");
    if (!in) return -1;
    FILE *out = fopen(dst, "wb");
    if (!out) { fclose(in); return -1; }
    char buf[65536];
    size_t n;
    int rc = 0;
    while ((n = fread(buf, 1, sizeof buf, in)) > 0)
        if (fwrite(buf, 1, n, out) != n) { rc = -1; break; }
    fclose(in);
    if (fclose(out) != 0) rc = -1;
    return rc;
}

int rm_rf(const char *path)
{
    struct stat st;
    if (lstat(path, &st) < 0) return -1;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *e;
            while ((e = readdir(d))) {
                if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
                char sub[1100];
                snprintf(sub, sizeof sub, "%s/%s", path, e->d_name);
                rm_rf(sub);
            }
            closedir(d);
        }
        return rmdir(path);
    }
    return unlink(path);
}

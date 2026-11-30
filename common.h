/* common.h - shared helpers for MiniMail server and client
 * Address format used everywhere:  user#domain   (no '@')
 */
#ifndef COMMON_H
#define COMMON_H

#include <stddef.h>
#include <sys/types.h>
#include <openssl/ssl.h>

typedef struct {
    int fd;
    SSL *ssl;               /* NULL until STARTTLS completes */
    char buf[16384];
    size_t pos, len;        /* read-buffer cursor */
} conn_t;

/* ---- connection layer (plain TCP or TLS, transparent to callers) ---- */
void conn_init(conn_t *c, int fd);
void conn_close(conn_t *c);
int  conn_write_all(conn_t *c, const void *data, size_t n);
int  conn_printf(conn_t *c, const char *fmt, ...);
int  conn_readline(conn_t *c, char *out, size_t max);   /* strips CRLF, -1 on EOF */
int  conn_read_exact(conn_t *c, void *out, size_t n);   /* 0 ok, -1 error */
int  conn_send_text(conn_t *c, const char *text, size_t len); /* dot-stuff + CRLF + ".\r\n" */
int  tcp_connect(const char *host, int port);

/* ---- TLS ---- */
SSL_CTX *tls_server_ctx(const char *cert, const char *key);
SSL_CTX *tls_client_ctx(void);
int conn_tls_accept(conn_t *c, SSL_CTX *ctx);
int conn_tls_connect(conn_t *c, SSL_CTX *ctx);

/* ---- misc helpers ---- */
void trim(char *s);
int  valid_addr(const char *a, char *user, char *domain);  /* user#domain, lowercases */
void sanitize_name(char *s);
int  mkpath(const char *path);
int  copy_file(const char *src, const char *dst);
int  rm_rf(const char *path);

#endif

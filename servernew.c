/* server.c - MiniMail server
 *
 *  - SMTP-like command parser: HELO/EHLO, STARTTLS, AUTH, MAIL FROM, RCPT TO/CC/BCC,
 *    ATTACH (binary), DATA, RSET, NOOP, QUIT
 *  - Mailbox commands (POP/IMAP-like): STAT, LIST, RETR, GETATT, DELE, SEARCH
 *  - Multiple domains, users.txt registry, domain routing table (routes.conf)
 *  - Store-and-forward spool queue with retry + bounce messages
 *  - Thread pool, timestamped logs, config file, TLS via STARTTLS (OpenSSL)
 *  - Addresses are user#domain (no '@')
 */
#include "common.h"
#include <pthread.h>
#include <signal.h>
#include <time.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>
#include <stdarg.h>
#include <ctype.h>
#include <errno.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>

#define MAXD 16
#define MAXU 256
#define MAXR 32
#define MAXRCPT 50
#define MAXATT 10
#define POOL_Q 256
#define MAX_DATA (2 * 1024 * 1024)

typedef struct { char domain[128]; char host[128]; int port; } route_t;
typedef struct { char user[64]; char domain[128]; char pass[128]; } user_t;
typedef struct { char name[128]; char tmp[700]; long size; } att_t;
typedef struct { char addr[192]; int type; } rcpt_t;   /* type 0=TO 1=CC 2=BCC */

static struct {
    int port, read_port, threads, require_tls, relay_tls, retry_interval, max_tries, max_att_mb;
    char hostname[128], datadir[256], usersfile[256], routesfile[256], logfile[256];
    char cert[256], key[256];
    char domains[MAXD][128];
    int ndomains;
} cfg;

static user_t users[MAXU];
static int nusers;
static route_t routes[MAXR];
static int nroutes;
static SSL_CTX *srv_ctx, *cli_ctx;
static volatile sig_atomic_t running = 1;

#define SETS(dst, v) snprintf((dst), sizeof(dst), "%s", (v))

/* ------------------------------------------------------------------ */
/* logging                                                             */
/* ------------------------------------------------------------------ */
static pthread_mutex_t log_mu = PTHREAD_MUTEX_INITIALIZER;
static FILE *logf;

static void logm(const char *fmt, ...)
{
    char msg[2048], ts[32];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(ts, sizeof ts, "%Y-%m-%d %H:%M:%S", &tm);
    pthread_mutex_lock(&log_mu);
    printf("[%s] %s\n", ts, msg);
    fflush(stdout);
    if (logf) { fprintf(logf, "[%s] %s\n", ts, msg); fflush(logf); }
    pthread_mutex_unlock(&log_mu);
}

/* ------------------------------------------------------------------ */
/* configuration / registry / routing table                            */
/* ------------------------------------------------------------------ */
static void set_defaults(void)
{
    memset(&cfg, 0, sizeof cfg);
    cfg.port = 2525; cfg.threads = 4; cfg.retry_interval = 10;
    cfg.max_tries = 5; cfg.max_att_mb = 10;
    SETS(cfg.hostname, "mail.local");
    SETS(cfg.datadir, "./data");
    SETS(cfg.usersfile, "users.txt");
    SETS(cfg.routesfile, "routes.conf");
    SETS(cfg.logfile, "mailserver.log");
}

static int load_config(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[512];
    while (fgets(line, sizeof line, f)) {
        trim(line);
        if (!line[0] || line[0] == '#') continue;
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = 0;
        char *k = line, *v = eq + 1;
        trim(k); trim(v);
        if (!strcmp(k, "port")) cfg.port = atoi(v);
        else if (!strcmp(k, "read_port")) cfg.read_port = atoi(v);
        else if (!strcmp(k, "threads")) cfg.threads = atoi(v);
        else if (!strcmp(k, "require_tls")) cfg.require_tls = atoi(v);
        else if (!strcmp(k, "relay_tls")) cfg.relay_tls = atoi(v);
        else if (!strcmp(k, "retry_interval")) cfg.retry_interval = atoi(v);
        else if (!strcmp(k, "max_tries")) cfg.max_tries = atoi(v);
        else if (!strcmp(k, "max_attachment_mb")) cfg.max_att_mb = atoi(v);
        else if (!strcmp(k, "hostname")) SETS(cfg.hostname, v);
        else if (!strcmp(k, "datadir")) SETS(cfg.datadir, v);
        else if (!strcmp(k, "usersfile")) SETS(cfg.usersfile, v);
        else if (!strcmp(k, "routesfile")) SETS(cfg.routesfile, v);
        else if (!strcmp(k, "logfile")) SETS(cfg.logfile, v);
        else if (!strcmp(k, "cert")) SETS(cfg.cert, v);
        else if (!strcmp(k, "key")) SETS(cfg.key, v);
        else if (!strcmp(k, "domains")) {
            char *save = NULL;
            for (char *t = strtok_r(v, ",", &save); t && cfg.ndomains < MAXD;
                 t = strtok_r(NULL, ",", &save)) {
                trim(t);
                for (char *p = t; *p; p++) *p = (char)tolower((unsigned char)*p);
                SETS(cfg.domains[cfg.ndomains], t);
                cfg.ndomains++;
            }
        }
    }
    fclose(f);
    if (cfg.threads < 1) cfg.threads = 1;
    if (cfg.threads > 64) cfg.threads = 64;
    return 0;
}

static void load_users(void)
{
    FILE *f = fopen(cfg.usersfile, "r");
    if (!f) { logm("WARN cannot open users file %s", cfg.usersfile); return; }
    char line[512];
    while (nusers < MAXU && fgets(line, sizeof line, f)) {
        trim(line);
        if (!line[0] || line[0] == '#') continue;
        char *c = strchr(line, ':');
        if (!c) continue;
        *c = 0;
        char u[64], d[128];
        if (!valid_addr(line, u, d)) { logm("WARN bad address in users file: %s", line); continue; }
        SETS(users[nusers].user, u);
        SETS(users[nusers].domain, d);
        SETS(users[nusers].pass, c + 1);
        nusers++;
    }
    fclose(f);
}

static void load_routes(void)
{
    FILE *f = fopen(cfg.routesfile, "r");
    if (!f) { logm("WARN cannot open routes file %s", cfg.routesfile); return; }
    char line[512];
    while (nroutes < MAXR && fgets(line, sizeof line, f)) {
        trim(line);
        if (!line[0] || line[0] == '#') continue;
        char d[128], h[128]; int p;
        if (sscanf(line, "%127s %127s %d", d, h, &p) == 3) {
            for (char *q = d; *q; q++) *q = (char)tolower((unsigned char)*q);
            SETS(routes[nroutes].domain, d);
            SETS(routes[nroutes].host, h);
            routes[nroutes].port = p;
            nroutes++;
        }
    }
    fclose(f);
}

static int is_local_domain(const char *d)
{
    for (int i = 0; i < cfg.ndomains; i++) if (!strcmp(cfg.domains[i], d)) return 1;
    return 0;
}

static route_t *find_route(const char *d)
{
    for (int i = 0; i < nroutes; i++) if (!strcmp(routes[i].domain, d)) return &routes[i];
    return NULL;
}

static int user_exists(const char *u, const char *d)
{
    for (int i = 0; i < nusers; i++)
        if (!strcmp(users[i].user, u) && !strcmp(users[i].domain, d)) return 1;
    return 0;
}

static int user_auth(const char *u, const char *d, const char *pw)
{
    for (int i = 0; i < nusers; i++)
        if (!strcmp(users[i].user, u) && !strcmp(users[i].domain, d))
            return strcmp(users[i].pass, pw) == 0;
    return 0;
}

/* ------------------------------------------------------------------ */
/* ids, paths, message helpers                                         */
/* ------------------------------------------------------------------ */
static pthread_mutex_t id_mu = PTHREAD_MUTEX_INITIALIZER;
static unsigned long id_counter;

static void make_stem(char *out, size_t n)
{
    pthread_mutex_lock(&id_mu);
    unsigned long c = ++id_counter;
    pthread_mutex_unlock(&id_mu);
    snprintf(out, n, "%010ld_%04lu_%05d", (long)time(NULL), c, (int)(getpid() % 100000));
}

static int valid_id(const char *id)
{
    size_t n = strlen(id);
    if (n < 1 || n > 60) return 0;
    for (size_t i = 0; i < n; i++) if (!isdigit((unsigned char)id[i]) && id[i] != '_') return 0;
    return 1;
}

static const char *norm_folder(const char *f)
{
    if (!strcasecmp(f, "inbox")) return "Inbox";
    if (!strcasecmp(f, "sent")) return "Sent";
    if (!strcasecmp(f, "trash")) return "Trash";
    if (!strcasecmp(f, "drafts")) return "Drafts";
    return NULL;
}

static void mbox_path(char *out, size_t n, const char *u, const char *d, const char *folder)
{
    snprintf(out, n, "%s/mail/%s/%s/%s", cfg.datadir, d, u, folder);
}

static void init_mailboxes(void)
{
    static const char *fl[4] = { "Inbox", "Sent", "Trash", "Drafts" };
    for (int i = 0; i < nusers; i++)
        for (int k = 0; k < 4; k++) {
            char p[600];
            mbox_path(p, sizeof p, users[i].user, users[i].domain, fl[k]);
            mkpath(p);
        }
}

/* header lookup inside an in-memory message (stops at the blank line) */
static int hdr_get(const char *text, const char *name, char *out, size_t n)
{
    size_t nl = strlen(name);
    out[0] = 0;
    const char *p = text;
    while (*p && *p != '\n') {
        const char *e = strchr(p, '\n');
        size_t ll = e ? (size_t)(e - p) : strlen(p);
        if (ll > nl && strncasecmp(p, name, nl) == 0 && p[nl] == ':') {
            const char *v = p + nl + 1;
            while (*v == ' ') v++;
            size_t vl = ll - (size_t)(v - p);
            if (vl >= n) vl = n - 1;
            memcpy(out, v, vl);
            out[vl] = 0;
            while (vl > 0 && (out[vl - 1] == '\r')) out[--vl] = 0;
            return 1;
        }
        if (!e) break;
        p = e + 1;
    }
    return 0;
}

static char *read_file(const char *path, size_t *len, size_t max)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz < 0 || (size_t)sz > max) { fclose(f); return NULL; }
    rewind(f);
    char *b = malloc((size_t)sz + 1);
    if (!b) { fclose(f); return NULL; }
    size_t r = fread(b, 1, (size_t)sz, f);
    b[r] = 0;
    fclose(f);
    if (len) *len = r;
    return b;
}

static int write_file(const char *path, const char *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    size_t w = fwrite(data, 1, len, f);
    if (fclose(f) != 0 || w != len) return -1;
    return 0;
}

/* Build a complete stored message (headers + body) */
static char *build_message(size_t *olen, const char *msgid, const char *from,
                           rcpt_t *rc, int nrc, att_t *at, int nat,
                           const char *subject, const char *irt, const char *body, int incl_bcc)
{
    char *buf = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&buf, &len);
    if (!f) return NULL;
    char ts[64];
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(ts, sizeof ts, "%a, %d %b %Y %H:%M:%S %z", &tm);
    fprintf(f, "Message-ID: <%s>\nDate: %s\nFrom: %s\n", msgid, ts, from);
    static const char *names[3] = { "To", "Cc", "Bcc" };
    for (int ty = 0; ty < 3; ty++) {
        if (ty == 2 && !incl_bcc) break;
        int first = 1;
        for (int i = 0; i < nrc; i++) {
            if (rc[i].type != ty) continue;
            if (first) { fprintf(f, "%s: %s", names[ty], rc[i].addr); first = 0; }
            else fprintf(f, ", %s", rc[i].addr);
        }
        if (!first) fputc('\n', f);
    }
    fprintf(f, "Subject: %s\n", subject);
    if (irt && irt[0]) fprintf(f, "In-Reply-To: %s\n", irt);
    if (nat > 0) {
        fprintf(f, "X-Attachments: ");
        for (int i = 0; i < nat; i++) fprintf(f, "%s%s:%ld", i ? ";" : "", at[i].name, at[i].size);
        fputc('\n', f);
    }
    fputc('\n', f);
    size_t bl = strlen(body);
    fwrite(body, 1, bl, f);
    if (bl == 0 || body[bl - 1] != '\n') fputc('\n', f);
    fclose(f);
    *olen = len;
    return buf;
}

static int store_local(const char *u, const char *d, const char *folder, const char *stem,
                       const char *text, size_t len, att_t *atts, int natt)
{
    char dir[600], path[800];
    mbox_path(dir, sizeof dir, u, d, folder);
    mkpath(dir);
    snprintf(path, sizeof path, "%s/%s.msg", dir, stem);
    if (write_file(path, text, len) < 0) return -1;
    if (natt > 0) {
        char ad[800];
        snprintf(ad, sizeof ad, "%s/%s.att", dir, stem);
        mkpath(ad);
        for (int i = 0; i < natt; i++) {
            char dst[1000];
            snprintf(dst, sizeof dst, "%s/%s", ad, atts[i].name);
            copy_file(atts[i].tmp, dst);
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* store-and-forward queue                                             */
/* ------------------------------------------------------------------ */
static void queue_dir(char *out, size_t n) { snprintf(out, n, "%s/queue", cfg.datadir); }

static int write_env(const char *qd, const char *stem, const char *from, const char *to,
                     const char *host, int port, int tries, time_t next)
{
    char tmp[800], fin[800];
    snprintf(tmp, sizeof tmp, "%s/%s.env.tmp", qd, stem);
    snprintf(fin, sizeof fin, "%s/%s.env", qd, stem);
    FILE *f = fopen(tmp, "w");
    if (!f) return -1;
    fprintf(f, "FROM=%s\nTO=%s\nHOST=%s\nPORT=%d\nTRIES=%d\nNEXT=%ld\n",
            from, to, host, port, tries, (long)next);
    fclose(f);
    return rename(tmp, fin);
}

static int enqueue(const char *from, const char *rcpt, route_t *r, const char *text,
                   size_t len, att_t *atts, int natt)
{
    char qd[600], stem[64], path[800];
    queue_dir(qd, sizeof qd);
    mkpath(qd);
    make_stem(stem, sizeof stem);
    snprintf(path, sizeof path, "%s/%s.msg", qd, stem);
    if (write_file(path, text, len) < 0) return -1;
    if (natt > 0) {
        char ad[800];
        snprintf(ad, sizeof ad, "%s/%s.att", qd, stem);
        mkpath(ad);
        for (int i = 0; i < natt; i++) {
            char dst[1000];
            snprintf(dst, sizeof dst, "%s/%s", ad, atts[i].name);
            copy_file(atts[i].tmp, dst);
        }
    }
    int rc = write_env(qd, stem, from, rcpt, r->host, r->port, 0, time(NULL));
    logm("QUEUE  %s -> %s via %s:%d (queue id %s)", from, rcpt, r->host, r->port, stem);
    return rc;
}

static int rexpect(conn_t *c, char first, char *line, size_t n)
{
    if (conn_readline(c, line, n) < 0) { snprintf(line, n, "connection lost"); return -1; }
    return line[0] == first ? 0 : -1;
}

/* Act as an SMTP-like client towards another organisation's server */
static int deliver_remote(const char *host, int port, const char *from, const char *to,
                          const char *text, size_t len, const char *attdir, char *err, size_t en)
{
    int fd = tcp_connect(host, port);
    if (fd < 0) { snprintf(err, en, "cannot connect to %s:%d", host, port); return -1; }
    conn_t c;
    conn_init(&c, fd);
    char line[1024];
    int rc = -1;

    if (rexpect(&c, '2', line, sizeof line) < 0) goto fail;
    conn_printf(&c, "HELO %s\r\n", cfg.hostname);
    if (rexpect(&c, '2', line, sizeof line) < 0) goto fail;
    if (cfg.relay_tls && cli_ctx) {
        conn_printf(&c, "STARTTLS\r\n");
        if (rexpect(&c, '2', line, sizeof line) < 0) goto fail;
        if (conn_tls_connect(&c, cli_ctx) < 0) { snprintf(line, sizeof line, "TLS handshake failed"); goto fail; }
        conn_printf(&c, "HELO %s\r\n", cfg.hostname);
        if (rexpect(&c, '2', line, sizeof line) < 0) goto fail;
    }
    conn_printf(&c, "MAIL FROM:<%s>\r\n", from);
    if (rexpect(&c, '2', line, sizeof line) < 0) goto fail;
    conn_printf(&c, "RCPT TO:<%s>\r\n", to);
    if (rexpect(&c, '2', line, sizeof line) < 0) goto fail;

    if (attdir) {
        DIR *d = opendir(attdir);
        if (d) {
            struct dirent *e;
            while ((e = readdir(d))) {
                if (e->d_name[0] == '.') continue;
                char p[1100];
                snprintf(p, sizeof p, "%s/%s", attdir, e->d_name);
                struct stat st;
                if (stat(p, &st) < 0) continue;
                conn_printf(&c, "ATTACH %s %ld\r\n", e->d_name, (long)st.st_size);
                if (rexpect(&c, '3', line, sizeof line) < 0) { closedir(d); goto fail; }
                FILE *f = fopen(p, "rb");
                char buf[65536];
                size_t n;
                int bad = 0;
                while (f && (n = fread(buf, 1, sizeof buf, f)) > 0)
                    if (conn_write_all(&c, buf, n) < 0) { bad = 1; break; }
                if (f) fclose(f);
                if (bad || rexpect(&c, '2', line, sizeof line) < 0) { closedir(d); goto fail; }
            }
            closedir(d);
        }
    }
    conn_printf(&c, "DATA\r\n");
    if (rexpect(&c, '3', line, sizeof line) < 0) goto fail;
    if (conn_send_text(&c, text, len) < 0) { snprintf(line, sizeof line, "write failed"); goto fail; }
    if (rexpect(&c, '2', line, sizeof line) < 0) goto fail;
    conn_printf(&c, "QUIT\r\n");
    rc = 0;
    goto done;
fail:
    snprintf(err, en, "%s", line);
done:
    conn_close(&c);
    return rc;
}

static void bounce(const char *from, const char *rcpt, const char *reason)
{
    char u[64], d[128];
    if (!valid_addr(from, u, d) || !is_local_domain(d) || !user_exists(u, d)) return;
    char stem[64], body[1024], id[160];
    make_stem(stem, sizeof stem);
    snprintf(id, sizeof id, "%s#%s", stem, cfg.hostname);
    snprintf(body, sizeof body,
             "Your message to %s could not be delivered.\nReason: %s\n"
             "The server gave up after %d attempts.\n", rcpt, reason, cfg.max_tries);
    rcpt_t rc = { .type = 0 };
    snprintf(rc.addr, sizeof rc.addr, "%s", from);
    size_t len;
    char *msg = build_message(&len, id, "mailer-daemon#local", &rc, 1, NULL, 0,
                              "Undelivered Mail Returned to Sender", "", body, 0);
    if (msg) {
        store_local(u, d, "Inbox", stem, msg, len, NULL, 0);
        free(msg);
        logm("BOUNCE to %s (undeliverable: %s)", from, rcpt);
    }
}

static void process_queue_item(const char *qd, const char *stem)
{
    char envp[800];
    snprintf(envp, sizeof envp, "%s/%s.env", qd, stem);
    FILE *f = fopen(envp, "r");
    if (!f) return;
    char from[192] = "", to[192] = "", host[128] = "", line[512];
    int port = 0, tries = 0;
    long next = 0;
    while (fgets(line, sizeof line, f)) {
        trim(line);
        if (!strncmp(line, "FROM=", 5)) SETS(from, line + 5);
        else if (!strncmp(line, "TO=", 3)) SETS(to, line + 3);
        else if (!strncmp(line, "HOST=", 5)) SETS(host, line + 5);
        else if (!strncmp(line, "PORT=", 5)) port = atoi(line + 5);
        else if (!strncmp(line, "TRIES=", 6)) tries = atoi(line + 6);
        else if (!strncmp(line, "NEXT=", 5)) next = atol(line + 5);
    }
    fclose(f);
    if (time(NULL) < next) return;

    char mp[800], ap[800], err[512] = "";
    snprintf(mp, sizeof mp, "%s/%s.msg", qd, stem);
    snprintf(ap, sizeof ap, "%s/%s.att", qd, stem);
    size_t len;
    char *text = read_file(mp, &len, MAX_DATA + 65536);
    int ok = -1;
    if (text) {
        ok = deliver_remote(host, port, from, to, text, len, ap, err, sizeof err);
        free(text);
    } else snprintf(err, sizeof err, "spool file missing");

    if (ok == 0) {
        logm("RELAY  delivered %s -> %s via %s:%d (after %d retries)", from, to, host, port, tries);
        unlink(envp); unlink(mp); rm_rf(ap);
    } else {
        tries++;
        logm("RELAY  attempt %d failed for %s -> %s: %s", tries, from, to, err);
        if (tries >= cfg.max_tries) {
            bounce(from, to, err);
            unlink(envp); unlink(mp); rm_rf(ap);
        } else {
            write_env(qd, stem, from, to, host, port, tries, time(NULL) + cfg.retry_interval);
        }
    }
}

static void *queue_thread(void *arg)
{
    (void)arg;
    char qd[600];
    queue_dir(qd, sizeof qd);
    mkpath(qd);
    while (running) {
        DIR *d = opendir(qd);
        if (d) {
            struct dirent *e;
            char names[64][80];
            int n = 0;
            while ((e = readdir(d)) && n < 64) {
                size_t l = strlen(e->d_name);
                if (l > 4 && !strcmp(e->d_name + l - 4, ".env") && l - 4 < 79) {
                    memcpy(names[n], e->d_name, l - 4);
                    names[n][l - 4] = 0;
                    n++;
                }
            }
            closedir(d);
            for (int i = 0; i < n && running; i++) process_queue_item(qd, names[i]);
        }
        for (int i = 0; i < 10 && running; i++) usleep(100000);
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* mailbox listing helpers                                             */
/* ------------------------------------------------------------------ */
static int cmp_str(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static int list_msgs(const char *dir, char ***out)
{
    DIR *d = opendir(dir);
    int cap = 16, n = 0;
    char **arr = malloc(sizeof(char *) * (size_t)cap);
    if (d) {
        struct dirent *e;
        while ((e = readdir(d))) {
            size_t l = strlen(e->d_name);
            if (l > 4 && !strcmp(e->d_name + l - 4, ".msg")) {
                if (n == cap) { cap *= 2; arr = realloc(arr, sizeof(char *) * (size_t)cap); }
                arr[n] = strndup(e->d_name, l - 4);
                n++;
            }
        }
        closedir(d);
    }
    qsort(arr, (size_t)n, sizeof(char *), cmp_str);
    *out = arr;
    return n;
}

static void free_list(char **a, int n)
{
    for (int i = 0; i < n; i++) free(a[i]);
    free(a);
}

static int count_msgs(const char *dir)
{
    char **a;
    int n = list_msgs(dir, &a);
    free_list(a, n);
    return n;
}

static int count_atts(const char *x)
{
    if (!x[0]) return 0;
    int n = 1;
    for (; *x; x++) if (*x == ';') n++;
    return n;
}

static int count_unread(const char *dir)
{
    char **a;
    int n = list_msgs(dir, &a), u = 0;
    for (int i = 0; i < n; i++) {
        char rp[900];
        snprintf(rp, sizeof rp, "%s/%s.read", dir, a[i]);
        if (access(rp, F_OK) != 0) u++;
    }
    free_list(a, n);
    return u;
}

/* ------------------------------------------------------------------ */
/* client session (SMTP-like protocol)                                 */
/* ------------------------------------------------------------------ */
typedef struct {
    conn_t c;
    char ip[48];
    int helo, authed, tls;
    int svc;                 /* 0 = sending (SMTP-like) port, 1 = reading (IMAP-like) port */
    char auser[64], adomain[128], aaddr[192];
    char from[192];
    int have_from;
    rcpt_t rc[MAXRCPT];
    int nrc;
    att_t att[MAXATT];
    int natt;
} session_t;

#define R(s, ...) conn_printf(&(s)->c, __VA_ARGS__)

static void reset_tx(session_t *s)
{
    for (int i = 0; i < s->natt; i++) unlink(s->att[i].tmp);
    s->natt = 0;
    s->nrc = 0;
    s->have_from = 0;
    if (s->svc == 1 && s->authed) s->have_from = 1;   /* reading port: ATTACH/DRAFT always allowed once logged in */
}

/* parse  PREFIX:<addr>  (prefix like "FROM" or "TO") */
static int parse_angle(const char *arg, const char *prefix, char *out, size_t n)
{
    size_t pl = strlen(prefix);
    if (strncasecmp(arg, prefix, pl) != 0 || arg[pl] != ':') return -1;
    const char *p = arg + pl + 1;
    while (*p == ' ') p++;
    if (*p != '<') return -1;
    const char *e = strchr(p, '>');
    if (!e || (size_t)(e - p - 1) >= n) return -1;
    memcpy(out, p + 1, (size_t)(e - p - 1));
    out[e - p - 1] = 0;
    return 0;
}

static const char *rcpt_check(session_t *s, const char *u, const char *d)
{
    if (is_local_domain(d)) return user_exists(u, d) ? NULL : "550 No such user";
    if (!s->authed) return "554 Relay access denied";
    if (!find_route(d)) return "550 No route to domain";
    return NULL;
}

/* deliver one stored message to every recipient: local Inbox or relay queue */
static void deliver_all(session_t *s, const char *stem, const char *full, size_t flen)
{
    for (int i = 0; i < s->nrc; i++) {
        int dup = 0;
        for (int j = 0; j < i; j++) if (!strcmp(s->rc[i].addr, s->rc[j].addr)) dup = 1;
        if (dup) continue;
        char u[64], d[128];
        valid_addr(s->rc[i].addr, u, d);
        if (is_local_domain(d)) {
            store_local(u, d, "Inbox", stem, full, flen, s->att, s->natt);
            logm("DELIVER local %s -> %s/Inbox", s->from, s->rc[i].addr);
        } else {
            route_t *r = find_route(d);
            if (r) enqueue(s->from, s->rc[i].addr, r, full, flen, s->att, s->natt);
        }
    }
}

/* message submitted by the logged-in user: send it, or just save it as a draft */
static int submit(session_t *s, const char *subject, const char *irt, const char *body, int draft)
{
    char stem[64], msgid[256];
    make_stem(stem, sizeof stem);
    snprintf(msgid, sizeof msgid, "%s#%s", stem, s->adomain);
    size_t flen = 0, slen = 0;
    if (draft) {
        char *d = build_message(&flen, msgid, s->aaddr, s->rc, s->nrc, s->att, s->natt, subject, irt, body, 1);
        if (!d) { R(s, "451 Local error in processing\r\n"); return -1; }
        store_local(s->auser, s->adomain, "Drafts", stem, d, flen, s->att, s->natt);
        free(d);
        logm("DRAFT  saved id=%s by %s subject=\"%s\"", stem, s->aaddr, subject);
        R(s, "250 Draft saved id=%s\r\n", stem);
        return 0;
    }
    char *full = build_message(&flen, msgid, s->aaddr, s->rc, s->nrc, s->att, s->natt, subject, irt, body, 0);
    char *sent = build_message(&slen, msgid, s->aaddr, s->rc, s->nrc, s->att, s->natt, subject, irt, body, 1);
    if (!full || !sent) { free(full); free(sent); R(s, "451 Local error in processing\r\n"); return -1; }
    logm("MSG    id=<%s> from=%s subject=\"%s\" rcpts=%d attachments=%d%s%s",
         msgid, s->aaddr, subject, s->nrc, s->natt, irt[0] ? " in-reply-to=" : "", irt);
    deliver_all(s, stem, full, flen);
    store_local(s->auser, s->adomain, "Sent", stem, sent, slen, s->att, s->natt);
    R(s, "250 Message accepted id=%s\r\n", stem);
    free(full);
    free(sent);
    return 0;
}

static void finish_data(session_t *s, char *data, size_t len, int draft)
{
    if (s->authed) {
        /* client supplies "Subject:" [+ "In-Reply-To:"], blank line, body; server builds the rest */
        char subject[512] = "", irt[256] = "";
        char hto[1024] = "", hcc[1024] = "", hbcc[1024] = "";
        char *p = data, *body = data;
        int found = 0;
        while (*p) {
            char *e = strchr(p, '\n');
            if (!e) e = p + strlen(p);
            if (e == p) { body = *e ? e + 1 : e; found = 1; break; }
            char *dst = NULL;
            size_t dn = 0;
            const char *v = NULL;
            if (!strncasecmp(p, "Subject:", 8)) { dst = subject; dn = sizeof subject; v = p + 8; }
            else if (!strncasecmp(p, "In-Reply-To:", 12)) { dst = irt; dn = sizeof irt; v = p + 12; }
            else if (draft && !strncasecmp(p, "To:", 3)) { dst = hto; dn = sizeof hto; v = p + 3; }
            else if (draft && !strncasecmp(p, "Cc:", 3)) { dst = hcc; dn = sizeof hcc; v = p + 3; }
            else if (draft && !strncasecmp(p, "Bcc:", 4)) { dst = hbcc; dn = sizeof hbcc; v = p + 4; }
            if (dst) {
                while (*v == ' ') v++;
                size_t vl = (size_t)(e - v);
                if (vl >= dn) vl = dn - 1;
                memcpy(dst, v, vl);
                dst[vl] = 0;
            }
            p = *e ? e + 1 : e;
        }
        if (!found) { body = data; subject[0] = 0; irt[0] = 0; }
        if (draft) {
            /* a draft carries its recipients in the headers (nothing is delivered) */
            s->nrc = 0;
            char *lists[3] = { hto, hcc, hbcc };
            for (int ty = 0; ty < 3; ty++) {
                char *save = NULL;
                for (char *tok = strtok_r(lists[ty], ", ;", &save); tok; tok = strtok_r(NULL, ", ;", &save)) {
                    char u[64], d[128];
                    if (!valid_addr(tok, u, d) || s->nrc >= MAXRCPT) continue;
                    snprintf(s->rc[s->nrc].addr, sizeof s->rc[s->nrc].addr, "%s#%s", u, d);
                    s->rc[s->nrc].type = ty;
                    s->nrc++;
                }
            }
        }
        submit(s, subject, irt, body, draft);
        return;
    }
    /* relayed from another server: keep headers verbatim, add Received trace */
    char stem[64], ts[64], rcv[512];
    make_stem(stem, sizeof stem);
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(ts, sizeof ts, "%a, %d %b %Y %H:%M:%S %z", &tm);
    snprintf(rcv, sizeof rcv, "Received: from %s (%s) by %s; %s\n", s->ip, s->from, cfg.hostname, ts);
    size_t flen = strlen(rcv) + len;
    char *full = malloc(flen + 1);
    if (!full) { R(s, "451 Local error in processing\r\n"); return; }
    strcpy(full, rcv);
    memcpy(full + strlen(rcv), data, len);
    full[flen] = 0;
    char mid[256];
    hdr_get(data, "Message-ID", mid, sizeof mid);
    logm("MSG    relayed in id=%s from=%s rcpts=%d attachments=%d", mid, s->from, s->nrc, s->natt);
    deliver_all(s, stem, full, flen);
    R(s, "250 Message accepted id=%s\r\n", stem);
    free(full);
}

static int do_data(session_t *s, int draft)
{
    R(s, "354 End data with <CRLF>.<CRLF>\r\n");
    size_t cap = 4096, len = 0;
    char *data = malloc(cap);
    int overflow = 0;
    char line[4096];
    for (;;) {
        int n = conn_readline(&s->c, line, sizeof line);
        if (n < 0) { free(data); return -1; }
        if (!strcmp(line, ".")) break;
        char *l = line[0] == '.' ? line + 1 : line;
        size_t ll = strlen(l);
        if (len + ll + 2 > MAX_DATA) { overflow = 1; continue; }
        while (len + ll + 2 > cap) { cap *= 2; data = realloc(data, cap); }
        memcpy(data + len, l, ll);
        len += ll;
        data[len++] = '\n';
    }
    data[len] = 0;
    if (overflow) R(s, "552 Message too large\r\n");
    else finish_data(s, data, len, draft);
    free(data);
    reset_tx(s);
    return 0;
}

static int do_attach(session_t *s, char *arg)
{
    char name[128];
    long size;
    if (sscanf(arg, "%127s %ld", name, &size) != 2 || size < 0) { R(s, "501 Usage: ATTACH name size\r\n"); return 0; }
    if (!s->have_from) { R(s, "503 Need MAIL FROM first\r\n"); return 0; }
    if (s->natt >= MAXATT) { R(s, "452 Too many attachments\r\n"); return 0; }
    if (size > (long)cfg.max_att_mb * 1024 * 1024) { R(s, "552 Attachment too large\r\n"); return 0; }
    sanitize_name(name);
    char td[600];
    snprintf(td, sizeof td, "%s/tmp", cfg.datadir);
    mkpath(td);
    att_t *a = &s->att[s->natt];
    SETS(a->name, name);
    char stem[64];
    make_stem(stem, sizeof stem);
    snprintf(a->tmp, sizeof a->tmp, "%s/%s_%d", td, stem, s->natt);
    a->size = size;
    R(s, "354 Send %ld bytes\r\n", size);
    FILE *f = fopen(a->tmp, "wb");
    char buf[65536];
    long left = size;
    int bad = (f == NULL);
    while (left > 0) {
        size_t k = left > (long)sizeof buf ? sizeof buf : (size_t)left;
        if (conn_read_exact(&s->c, buf, k) < 0) { if (f) fclose(f); unlink(a->tmp); return -1; }
        if (f && fwrite(buf, 1, k, f) != k) bad = 1;
        left -= (long)k;
    }
    if (f) fclose(f);
    if (bad) { R(s, "452 Storage error\r\n"); unlink(a->tmp); return 0; }
    s->natt++;
    logm("ATTACH %s (%ld bytes) received from %s", name, size, s->ip);
    R(s, "250 Attachment received\r\n");
    return 0;
}

static void cmd_flag(session_t *s, const char *fo, const char *id, const char *what)
{
    char dir[600], mp[800], rp[800];
    mbox_path(dir, sizeof dir, s->auser, s->adomain, fo);
    snprintf(mp, sizeof mp, "%s/%s.msg", dir, id);
    snprintf(rp, sizeof rp, "%s/%s.read", dir, id);
    if (access(mp, F_OK) != 0) { R(s, "550 No such message\r\n"); return; }
    if (!strcasecmp(what, "READ")) {
        FILE *f = fopen(rp, "w");
        if (f) fclose(f);
        R(s, "250 Marked as read\r\n");
    } else if (!strcasecmp(what, "UNREAD")) {
        unlink(rp);
        R(s, "250 Marked as unread\r\n");
    } else R(s, "501 Usage: FLAG folder id READ|UNREAD\r\n");
    logm("FLAG   %s marked %s/%s as %s", s->aaddr, fo, id, what);
}

/* ---- mailbox commands ---- */
static void cmd_list(session_t *s, const char *fo)
{
    char dir[600], **names;
    mbox_path(dir, sizeof dir, s->auser, s->adomain, fo);
    int n = list_msgs(dir, &names);
    R(s, "211 %d messages\r\n", n);
    for (int i = 0; i < n; i++) {
        char path[800], head[8192];
        snprintf(path, sizeof path, "%s/%s.msg", dir, names[i]);
        struct stat st;
        if (stat(path, &st) < 0) continue;
        FILE *f = fopen(path, "rb");
        size_t hl = 0;
        if (f) { hl = fread(head, 1, sizeof head - 1, f); fclose(f); }
        head[hl] = 0;
        char from[192], to[192], date[96], subj[512], xat[1024], mid[256], irt[256];
        hdr_get(head, "Message-ID", mid, sizeof mid);
        hdr_get(head, "In-Reply-To", irt, sizeof irt);
        hdr_get(head, "From", from, sizeof from);
        hdr_get(head, "To", to, sizeof to);
        hdr_get(head, "Date", date, sizeof date);
        hdr_get(head, "Subject", subj, sizeof subj);
        hdr_get(head, "X-Attachments", xat, sizeof xat);
        char rp[900];
        snprintf(rp, sizeof rp, "%s/%s.read", dir, names[i]);
        int flag = strcmp(fo, "Inbox") ? 1 : (access(rp, F_OK) == 0);
        R(s, "%s|%ld|%d|%d|%s|%s|%s|%s|%s\r\n", names[i], (long)st.st_size, count_atts(xat), flag, mid, irt,
          (!strcmp(fo, "Sent") || !strcmp(fo, "Drafts")) ? to : from, date, subj);
    }
    R(s, ".\r\n");
    free_list(names, n);
}

static void cmd_retr(session_t *s, const char *fo, const char *id)
{
    char dir[600], path[800];
    mbox_path(dir, sizeof dir, s->auser, s->adomain, fo);
    snprintf(path, sizeof path, "%s/%s.msg", dir, id);
    size_t len;
    char *t = read_file(path, &len, MAX_DATA + 65536);
    if (!t) { R(s, "550 No such message\r\n"); return; }
    R(s, "250 OK\r\n");
    conn_send_text(&s->c, t, len);
    free(t);
    if (!strcmp(fo, "Inbox")) {
        char rp[800];
        snprintf(rp, sizeof rp, "%s/%s.read", dir, id);
        FILE *f = fopen(rp, "w");
        if (f) fclose(f);
    }
}

static void cmd_getatt(session_t *s, const char *fo, const char *id, char *name)
{
    sanitize_name(name);
    char dir[600], path[1000];
    mbox_path(dir, sizeof dir, s->auser, s->adomain, fo);
    snprintf(path, sizeof path, "%s/%s.att/%s", dir, id, name);
    struct stat st;
    if (stat(path, &st) < 0) { R(s, "550 No such attachment\r\n"); return; }
    FILE *f = fopen(path, "rb");
    if (!f) { R(s, "550 Cannot open attachment\r\n"); return; }
    R(s, "250 %ld\r\n", (long)st.st_size);
    char buf[65536];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0)
        if (conn_write_all(&s->c, buf, n) < 0) break;
    fclose(f);
    logm("DOWNLOAD %s/%s/%s by %s (%ld bytes)", fo, id, name, s->aaddr, (long)st.st_size);
}

static void cmd_dele(session_t *s, const char *fo, const char *id)
{
    char dir[600], mp[800], ap[800];
    mbox_path(dir, sizeof dir, s->auser, s->adomain, fo);
    snprintf(mp, sizeof mp, "%s/%s.msg", dir, id);
    snprintf(ap, sizeof ap, "%s/%s.att", dir, id);
    if (access(mp, F_OK) != 0) { R(s, "550 No such message\r\n"); return; }
    {
        char rp[800];
        snprintf(rp, sizeof rp, "%s/%s.read", dir, id);
        unlink(rp);
    }
    if (!strcmp(fo, "Trash") || !strcmp(fo, "Drafts")) {
        unlink(mp);
        rm_rf(ap);
        logm("DELETE %s permanently removed %s", s->aaddr, id);
        R(s, "250 Deleted permanently\r\n");
    } else {
        char td[600], tm[800], ta[800];
        mbox_path(td, sizeof td, s->auser, s->adomain, "Trash");
        mkpath(td);
        snprintf(tm, sizeof tm, "%s/%s.msg", td, id);
        snprintf(ta, sizeof ta, "%s/%s.att", td, id);
        rename(mp, tm);
        if (access(ap, F_OK) == 0) rename(ap, ta);
        logm("DELETE %s moved %s from %s to Trash", s->aaddr, id, fo);
        R(s, "250 Moved to Trash\r\n");
    }
}

static void cmd_search(session_t *s, const char *text)
{
    static const char *fl[4] = { "Inbox", "Sent", "Trash", "Drafts" };
    int mode = 0;   /* 0 = anything, 1 = subject, 2 = message-id */
    if (!strncasecmp(text, "SUBJECT ", 8)) { mode = 1; text += 8; }
    else if (!strncasecmp(text, "ID ", 3)) { mode = 2; text += 3; }
    while (*text == ' ') text++;
    char *out = NULL;
    size_t olen = 0;
    FILE *o = open_memstream(&out, &olen);
    int hits = 0;
    for (int k = 0; k < 4; k++) {
        char dir[600], **names;
        mbox_path(dir, sizeof dir, s->auser, s->adomain, fl[k]);
        int n = list_msgs(dir, &names);
        for (int i = 0; i < n; i++) {
            char path[800];
            snprintf(path, sizeof path, "%s/%s.msg", dir, names[i]);
            char *t = read_file(path, NULL, MAX_DATA + 65536);
            if (!t) continue;
            char from[192], to[192], date[96], subj[512], mid[256];
            hdr_get(t, "Subject", subj, sizeof subj);
            hdr_get(t, "Message-ID", mid, sizeof mid);
            int match = mode == 1 ? strcasestr(subj, text) != NULL
                      : mode == 2 ? strcasestr(mid, text) != NULL
                      : strcasestr(t, text) != NULL;
            if (match) {
                hdr_get(t, "From", from, sizeof from);
                hdr_get(t, "To", to, sizeof to);
                hdr_get(t, "Date", date, sizeof date);
                hdr_get(t, "Subject", subj, sizeof subj);
                fprintf(o, "%s|%s|%s|%s|%s\r\n", fl[k], names[i], (!strcmp(fl[k], "Sent") || !strcmp(fl[k], "Drafts")) ? to : from, date, subj);
                hits++;
            }
            free(t);
        }
        free_list(names, n);
    }
    fclose(o);
    R(s, "211 %d matches\r\n", hits);
    if (olen) conn_write_all(&s->c, out, olen);
    R(s, ".\r\n");
    free(out);
    logm("SEARCH %s for %s \"%s\": %d hits", s->aaddr, mode == 1 ? "subject" : mode == 2 ? "message-id" : "text", text, hits);
}

static int in_list(const char *const *l, const char *v)
{
    for (; *l; l++) if (!strcmp(*l, v)) return 1;
    return 0;
}

static void session_run(int fd, const char *ip, int svc)
{
    session_t *s = calloc(1, sizeof *s);
    if (!s) { close(fd); return; }
    conn_init(&s->c, fd);
    SETS(s->ip, ip);
    s->svc = svc;
    char tag[96];
    snprintf(tag, sizeof tag, "%s %s", svc ? "IMAP" : "SMTP", ip);
    struct timeval tv = { svc ? 1800 : 300, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    logm("CONNECT %s (port %d)", tag, svc ? cfg.read_port : cfg.port);
    R(s, "220 %s MiniMail %s service ready\r\n", cfg.hostname, svc ? "IMAP-like reading" : "SMTP-like sending");

    char line[2048];
    for (;;) {
        if (conn_readline(&s->c, line, sizeof line) < 0) break;
        char verb[32];
        char *arg = line;
        int i = 0;
        while (*arg && *arg != ' ' && i < 31) verb[i++] = (char)toupper((unsigned char)*arg++);
        verb[i] = 0;
        while (*arg == ' ') arg++;
        logm("%s C: %s", tag, strcmp(verb, "AUTH") ? line : "AUTH ****");

        static const char *const smtp_only[] = { "MAIL", "RCPT", "DATA", NULL };
        static const char *const imap_only[] = { "STAT", "LIST", "RETR", "GETATT", "DELE", "SEARCH", "FLAG", "DRAFT", NULL };
        if (s->svc != 0 && in_list(smtp_only, verb)) {
            R(s, "502 Not available on the reading (IMAP) port - use the sending (SMTP) port %d\r\n", cfg.port);
            continue;
        }
        if (s->svc != 1 && in_list(imap_only, verb)) {
            R(s, "502 Not available on the sending (SMTP) port - use the reading (IMAP) port %d\r\n", cfg.read_port);
            continue;
        }

#define NEEDAUTH if (!s->authed) { R(s, "530 Authentication required\r\n"); continue; }

        if (!strcmp(verb, "HELO") || !strcmp(verb, "EHLO")) {
            s->helo = 1;
            R(s, "250 %s Hello %s [%s AUTH %s]\r\n", cfg.hostname, *arg ? arg : "client",
              (srv_ctx && !s->tls) ? "STARTTLS" : (s->tls ? "TLS-ACTIVE" : "NO-TLS"),
              s->svc ? "STAT LIST RETR GETATT DELE SEARCH FLAG DRAFT ATTACH" : "MAIL RCPT ATTACH DATA");
        } else if (!strcmp(verb, "STARTTLS")) {
            if (!srv_ctx) { R(s, "454 TLS not available\r\n"); continue; }
            if (s->tls) { R(s, "503 TLS already active\r\n"); continue; }
            R(s, "220 Ready to start TLS\r\n");
            if (conn_tls_accept(&s->c, srv_ctx) < 0) { logm("TLS handshake failed from %s", ip); break; }
            s->tls = 1; s->helo = 0; s->authed = 0;
            reset_tx(s);
            logm("TLS established on %s (%s)", tag, SSL_get_version(s->c.ssl));
        } else if (!strcmp(verb, "AUTH")) {
            if (cfg.require_tls && !s->tls) { R(s, "530 Must issue STARTTLS first\r\n"); continue; }
            char *pw = strchr(arg, ' ');
            if (!pw) { R(s, "501 Usage: AUTH user#domain password\r\n"); continue; }
            *pw++ = 0;
            while (*pw == ' ') pw++;
            char u[64], d[128];
            if (!valid_addr(arg, u, d) || !is_local_domain(d) || !user_auth(u, d, pw)) {
                logm("AUTH FAIL for %s on %s", arg, tag);
                R(s, "535 Authentication failed\r\n");
                continue;
            }
            s->authed = 1;
            SETS(s->auser, u); SETS(s->adomain, d);
            snprintf(s->aaddr, sizeof s->aaddr, "%s#%s", u, d);
            if (s->svc == 1) { SETS(s->from, s->aaddr); s->have_from = 1; }
            logm("AUTH OK  %s on %s", s->aaddr, tag);
            R(s, "235 Authentication successful\r\n");
        } else if (!strcmp(verb, "MAIL")) {
            char addr[192], u[64], d[128];
            if (parse_angle(arg, "FROM", addr, sizeof addr) < 0 || !valid_addr(addr, u, d)) {
                R(s, "501 Syntax: MAIL FROM:<user#domain>\r\n"); continue;
            }
            char norm[192];
            snprintf(norm, sizeof norm, "%s#%s", u, d);
            if (s->authed && strcmp(norm, s->aaddr) != 0) { R(s, "553 Sender must match authenticated user\r\n"); continue; }
            reset_tx(s);
            SETS(s->from, norm);
            s->have_from = 1;
            R(s, "250 Sender OK\r\n");
        } else if (!strcmp(verb, "RCPT")) {
            if (!s->have_from) { R(s, "503 Need MAIL FROM first\r\n"); continue; }
            char addr[192], u[64], d[128];
            int type = -1;
            if (!parse_angle(arg, "TO", addr, sizeof addr)) type = 0;
            else if (!parse_angle(arg, "CC", addr, sizeof addr)) type = 1;
            else if (!parse_angle(arg, "BCC", addr, sizeof addr)) type = 2;
            if (type < 0 || !valid_addr(addr, u, d)) {
                R(s, "501 Syntax: RCPT TO:<user#domain> (use '#', not '@')\r\n"); continue;
            }
            if (s->nrc >= MAXRCPT) { R(s, "452 Too many recipients\r\n"); continue; }
            {
                const char *err = rcpt_check(s, u, d);
                if (err) { R(s, "%s %s#%s\r\n", err, u, d); continue; }
            }
            snprintf(s->rc[s->nrc].addr, sizeof s->rc[s->nrc].addr, "%s#%s", u, d);
            s->rc[s->nrc].type = type;
            s->nrc++;
            R(s, "250 Recipient OK\r\n");
        } else if (!strcmp(verb, "ATTACH")) {
            if (do_attach(s, arg) < 0) break;
        } else if (!strcmp(verb, "DATA")) {
            if (!s->have_from || s->nrc == 0) { R(s, "503 Need MAIL FROM and RCPT first\r\n"); continue; }
            if (do_data(s, 0) < 0) break;
        } else if (!strcmp(verb, "DRAFT")) {
            NEEDAUTH
            if (!s->have_from) { R(s, "503 Need MAIL FROM first\r\n"); continue; }
            if (do_data(s, 1) < 0) break;
        } else if (!strcmp(verb, "FLAG")) {
            NEEDAUTH
            char fn[32], id[64], what[16];
            const char *fo;
            if (sscanf(arg, "%31s %63s %15s", fn, id, what) != 3 || !(fo = norm_folder(fn)) || !valid_id(id)) {
                R(s, "501 Usage: FLAG folder id READ|UNREAD\r\n"); continue;
            }
            cmd_flag(s, fo, id, what);
        } else if (!strcmp(verb, "RSET")) {
            reset_tx(s);
            R(s, "250 Reset OK\r\n");
        } else if (!strcmp(verb, "NOOP")) {
            R(s, "250 OK\r\n");
        } else if (!strcmp(verb, "STAT")) {
            NEEDAUTH
            static const char *fl[4] = { "Inbox", "Sent", "Trash", "Drafts" };
            int cnt[4];
            for (int k = 0; k < 4; k++) {
                char b[600];
                mbox_path(b, sizeof b, s->auser, s->adomain, fl[k]);
                cnt[k] = count_msgs(b);
            }
            char ib[600];
            mbox_path(ib, sizeof ib, s->auser, s->adomain, "Inbox");
            R(s, "211 inbox=%d sent=%d trash=%d drafts=%d unread=%d\r\n", cnt[0], cnt[1], cnt[2], cnt[3], count_unread(ib));
        } else if (!strcmp(verb, "LIST")) {
            NEEDAUTH
            const char *fo = norm_folder(arg);
            if (!fo) { R(s, "501 Unknown folder (Inbox|Sent|Trash)\r\n"); continue; }
            cmd_list(s, fo);
        } else if (!strcmp(verb, "RETR") || !strcmp(verb, "DELE")) {
            NEEDAUTH
            char fn[32], id[64];
            const char *fo;
            if (sscanf(arg, "%31s %63s", fn, id) != 2 || !(fo = norm_folder(fn)) || !valid_id(id)) {
                R(s, "501 Usage: %s folder id\r\n", verb); continue;
            }
            if (verb[0] == 'R') cmd_retr(s, fo, id); else cmd_dele(s, fo, id);
        } else if (!strcmp(verb, "GETATT")) {
            NEEDAUTH
            char fn[32], id[64], name[128];
            const char *fo;
            if (sscanf(arg, "%31s %63s %127s", fn, id, name) != 3 || !(fo = norm_folder(fn)) || !valid_id(id)) {
                R(s, "501 Usage: GETATT folder id filename\r\n"); continue;
            }
            cmd_getatt(s, fo, id, name);
        } else if (!strcmp(verb, "SEARCH")) {
            NEEDAUTH
            if (!*arg) { R(s, "501 Usage: SEARCH text\r\n"); continue; }
            cmd_search(s, arg);
        } else if (!strcmp(verb, "QUIT") || !strcmp(verb, "LOGOUT")) {
            R(s, "221 Bye\r\n");
            break;
        } else if (!verb[0]) {
            continue;
        } else {
            R(s, "500 Unknown command\r\n");
        }
    }
    logm("DISCONNECT %s", tag);
    reset_tx(s);
    conn_close(&s->c);
    free(s);
}

/* ------------------------------------------------------------------ */
/* thread pool + main                                                  */
/* ------------------------------------------------------------------ */
typedef struct { int fd, svc; char ip[48]; } job_t;
static job_t jq[POOL_Q];
static int jh, jt, jn;
static pthread_mutex_t jmu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t jcv = PTHREAD_COND_INITIALIZER;

static void *worker(void *arg)
{
    (void)arg;
    for (;;) {
        pthread_mutex_lock(&jmu);
        while (jn == 0 && running) pthread_cond_wait(&jcv, &jmu);
        if (jn == 0 && !running) { pthread_mutex_unlock(&jmu); break; }
        job_t j = jq[jh];
        jh = (jh + 1) % POOL_Q;
        jn--;
        pthread_mutex_unlock(&jmu);
        session_run(j.fd, j.ip, j.svc);
    }
    return NULL;
}

static void on_signal(int sig) { (void)sig; running = 0; }

static int make_listener(int port)
{
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = htons((uint16_t)port);
    if (bind(ls, (struct sockaddr *)&a, sizeof a) < 0 || listen(ls, 64) < 0) {
        fprintf(stderr, "cannot listen on port %d: ", port);
        perror("");
        return -1;
    }
    return ls;
}

int main(int argc, char **argv)
{
    const char *cf = "server.conf";
    for (int i = 1; i < argc; i++)
        if (!strcmp(argv[i], "-c") && i + 1 < argc) cf = argv[++i];

    set_defaults();
    if (load_config(cf) < 0) { fprintf(stderr, "cannot read config file %s\n", cf); return 1; }
    mkpath(cfg.datadir);
    logf = fopen(cfg.logfile, "a");
    load_users();
    load_routes();
    init_mailboxes();

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    if (cfg.cert[0]) {
        srv_ctx = tls_server_ctx(cfg.cert, cfg.key);
        if (!srv_ctx) logm("WARN TLS disabled: cannot load %s / %s", cfg.cert, cfg.key);
    }
    cli_ctx = tls_client_ctx();

    int ls[2] = { make_listener(cfg.port), -1 };
    if (ls[0] < 0) return 1;
    if (cfg.read_port > 0) {
        ls[1] = make_listener(cfg.read_port);
        if (ls[1] < 0) return 1;
    }

    logm("MiniMail server '%s' | sending (SMTP-like) port %d | reading (IMAP-like) port %d | domains:",
         cfg.hostname, cfg.port, cfg.read_port);
    if (cfg.read_port <= 0) logm("WARN no read_port in %s - clients cannot read mail. Add e.g. read_port=1430", cf);
    for (int i = 0; i < cfg.ndomains; i++) logm("   local domain: %s", cfg.domains[i]);
    for (int i = 0; i < nroutes; i++) logm("   route: %s -> %s:%d", routes[i].domain, routes[i].host, routes[i].port);
    logm("users loaded: %d | worker threads: %d | TLS: %s | relay TLS: %s",
         nusers, cfg.threads, srv_ctx ? "available (STARTTLS)" : "off", cfg.relay_tls ? "on" : "off");

    pthread_t tid, qt;
    for (int i = 0; i < cfg.threads; i++) {
        pthread_create(&tid, NULL, worker, NULL);
        pthread_detach(tid);
    }
    pthread_create(&qt, NULL, queue_thread, NULL);
    pthread_detach(qt);

    while (running) {
        struct pollfd pfd[2];
        int map[2], np = 0;
        for (int i = 0; i < 2; i++) {
            if (ls[i] < 0) continue;
            pfd[np].fd = ls[i];
            pfd[np].events = POLLIN;
            pfd[np].revents = 0;
            map[np++] = i;
        }
        int r = poll(pfd, (nfds_t)np, 1000);
        if (r <= 0) continue;
        for (int k = 0; k < np; k++) {
            if (!(pfd[k].revents & POLLIN)) continue;
            struct sockaddr_in ca;
            socklen_t cl = sizeof ca;
            int fd = accept(pfd[k].fd, (struct sockaddr *)&ca, &cl);
            if (fd < 0) continue;
            pthread_mutex_lock(&jmu);
            if (jn == POOL_Q) {
                pthread_mutex_unlock(&jmu);
                const char *busy = "421 Server busy\r\n";
                if (write(fd, busy, strlen(busy)) < 0) { /* ignore */ }
                close(fd);
                continue;
            }
            job_t *j = &jq[jt];
            j->fd = fd;
            j->svc = map[k];
            inet_ntop(AF_INET, &ca.sin_addr, j->ip, sizeof j->ip);
            jt = (jt + 1) % POOL_Q;
            jn++;
            pthread_cond_signal(&jcv);
            pthread_mutex_unlock(&jmu);
        }
    }
    logm("shutting down");
    pthread_cond_broadcast(&jcv);
    usleep(500000);
    for (int i = 0; i < 2; i++) if (ls[i] >= 0) close(ls[i]);
    if (logf) fclose(logf);
    return 0;
}

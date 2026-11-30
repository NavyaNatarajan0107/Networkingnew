/* client.c - MiniMail client: a text-mode "Outlook-like" mail program
 *
 * Two connections, like a real mail client:
 *   SENDING port (SMTP-like)  : HELO, STARTTLS, AUTH, MAIL FROM, RCPT TO, ATTACH, DATA
 *   READING port (IMAP-like)  : STAT, LIST, RETR, GETATT, DELE, SEARCH, FLAG, DRAFT
 *
 * usage: mailclient [-s server] [-p sending_port] [-r reading_port] [-u user#domain] [-w password]
 *   anything not given on the command line is asked for interactively.
 *   TLS (STARTTLS) is used automatically when the server offers it.
 */
#include "common.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <termios.h>
#include <sys/stat.h>
#include <ctype.h>
#include <time.h>

#define NF 4
#define MAXA 10
static const char *FOLDERS[NF] = { "Inbox", "Sent", "Trash", "Drafts" };
static const char *TMPD = ".minimail_tmp";    /* temporary files for forwarded / draft attachments */

typedef struct {
    char id[64];
    long size;
    int natt, unread;
    char mid[256], irt[256], peer[192], date[96], subject[512];
} mi_t;

typedef struct {
    char mid[256], irt[256], from[192], to[512], cc[512], bcc[512], subj[512], date[96];
    char att[16][128];
    long attsz[16];
    int natt;
    char *body;
} msg_t;

/* a message being written / sent */
typedef struct {
    char to[1024], cc[1024], bcc[1024], subj[512], irt[256];
    char *body;
    char path[MAXA][512];
    int is_tmp[MAXA];
    int np;
} out_t;

static conn_t C;                       /* READING connection (IMAP-like) */
static SSL_CTX *cctx;
static char resp[2048];
static char self[192];
static char g_host[128] = "127.0.0.1";
static char g_pass[128];
static int g_sport = 2525, g_rport = 1430;
static mi_t *items[NF];
static int nitems[NF];
static FILE *clog;

/* ---------------- logging ---------------- */
static void clogm(const char *fmt, ...)
{
    if (!clog) return;
    char msg[2048], ts[32];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(ts, sizeof ts, "%Y-%m-%d %H:%M:%S", &tm);
    fprintf(clog, "[%s] %s\n", ts, msg);
    fflush(clog);
}

static int fidx(const char *f)
{
    for (int i = 0; i < NF; i++) if (!strcasecmp(f, FOLDERS[i])) return i;
    return -1;
}

/* send one command line on connection c, read one status line; returns numeric code */
static int ccmd(conn_t *c, const char *tag, const char *fmt, ...)
{
    char tmp[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    clogm("%s SEND  %s", tag, strncmp(tmp, "AUTH ", 5) ? tmp : "AUTH ****");
    if (conn_printf(c, "%s\r\n", tmp) < 0) { snprintf(resp, sizeof resp, "connection lost"); return -1; }
    if (conn_readline(c, resp, sizeof resp) < 0) {
        snprintf(resp, sizeof resp, "connection lost");
        clogm("%s ERROR connection lost", tag);
        return -1;
    }
    clogm("%s REPLY %s", tag, resp);
    return atoi(resp);
}
#define sendcmd(...) ccmd(&C, "IMAP", __VA_ARGS__)       /* reading connection */
#define scmd(c, ...) ccmd((c), "SMTP", __VA_ARGS__)      /* sending connection */

static char *prompt(const char *label, char *buf, size_t n)
{
    printf("%s", label);
    fflush(stdout);
    if (!fgets(buf, (int)n, stdin)) return NULL;
    buf[strcspn(buf, "\r\n")] = 0;
    return buf;
}

/* prompt with a default value: pressing Enter keeps the default */
static char *prompt_def(const char *label, char *buf, size_t n, const char *def)
{
    char lab[512];
    if (def && def[0]) snprintf(lab, sizeof lab, "%s [%s]: ", label, def);
    else snprintf(lab, sizeof lab, "%s: ", label);
    if (!prompt(lab, buf, n)) return NULL;
    if (!buf[0] && def) snprintf(buf, n, "%s", def);
    return buf;
}

/* ---------------- connect + login (used for both ports) ---------------- */
/* returns 0 ok, -1 cannot connect / protocol error, -2 bad credentials */
static int open_conn(conn_t *c, int port, const char *tag)
{
    int fd = tcp_connect(g_host, port);
    if (fd < 0) {
        fprintf(stderr, "cannot connect to %s:%d (%s port)\n", g_host, port, tag);
        clogm("%s ERROR cannot connect to %s:%d", tag, g_host, port);
        return -1;
    }
    conn_init(c, fd);
    if (conn_readline(c, resp, sizeof resp) < 0 || resp[0] != '2') {
        fprintf(stderr, "bad greeting from %s port: %s\n", tag, resp);
        return -1;
    }
    clogm("%s connected to %s:%d - %s", tag, g_host, port, resp);
    if (ccmd(c, tag, "HELO mailclient") != 250) { fprintf(stderr, "HELO failed: %s\n", resp); return -1; }
    if (ccmd(c, tag, "STARTTLS") == 220) {
        if (conn_tls_connect(c, cctx) < 0) { fprintf(stderr, "TLS handshake failed\n"); return -1; }
        clogm("%s TLS established (%s)", tag, SSL_get_version(c->ssl));
        if (ccmd(c, tag, "HELO mailclient") != 250) { fprintf(stderr, "HELO failed: %s\n", resp); return -1; }
    } else printf("(%s server has no TLS, continuing without encryption)\n", tag);
    if (ccmd(c, tag, "AUTH %s %s", self, g_pass) != 235) return -2;
    return 0;
}

/* ---------------- folder listing ---------------- */
static int fetch_list(int fi)
{
    int code = sendcmd("LIST %s", FOLDERS[fi]);
    if (code != 211) { printf("  error: %s\n", resp); return -1; }
    int n = atoi(resp + 4);
    free(items[fi]);
    items[fi] = calloc((size_t)(n > 0 ? n : 1), sizeof(mi_t));
    nitems[fi] = 0;
    char line[8192];
    while (conn_readline(&C, line, sizeof line) >= 0) {
        if (!strcmp(line, ".")) break;
        /* id|size|natt|flag|mid|irt|peer|date|subject */
        char *f[8];
        char *p = line;
        int k;
        for (k = 0; k < 8; k++) {
            f[k] = p;
            char *q = strchr(p, '|');
            if (!q) break;
            *q = 0;
            p = q + 1;
        }
        if (k < 8 || nitems[fi] >= n) continue;
        mi_t *m = &items[fi][nitems[fi]++];
        snprintf(m->id, sizeof m->id, "%s", f[0]);
        m->size = atol(f[1]);
        m->natt = atoi(f[2]);
        m->unread = !atoi(f[3]);
        snprintf(m->mid, sizeof m->mid, "%s", f[4]);
        snprintf(m->irt, sizeof m->irt, "%s", f[5]);
        snprintf(m->peer, sizeof m->peer, "%s", f[6]);
        snprintf(m->date, sizeof m->date, "%s", f[7]);
        snprintf(m->subject, sizeof m->subject, "%s", p);
    }
    return 0;
}

static void show_folders(void)
{
    int a = 0, b = 0, c = 0, d = 0, u = 0;
    if (sendcmd("STAT") == 211)
        sscanf(resp + 4, "inbox=%d sent=%d trash=%d drafts=%d unread=%d", &a, &b, &c, &d, &u);
    printf("\n  +-- Folders ---------------------------------------------------+\n");
    printf("  |  Inbox (%d, %d unread)   Sent (%d)   Drafts (%d)   Trash (%d)\n", a, u, b, d, c);
    printf("  +--------------------------------------------------------------+\n");
}

static void show_list(int fi)
{
    if (fetch_list(fi) < 0) return;
    printf("\n  == %s (%d messages) ==\n", FOLDERS[fi], nitems[fi]);
    printf("  %3s  %-2s %-20s  %-22s  %-28s  %3s  %7s\n", "#", "", "Date",
           (fi == 1 || fi == 3) ? "To" : "From", "Subject", "Att", "Size");
    for (int i = 0; i < nitems[fi]; i++) {
        mi_t *m = &items[fi][i];
        const char *d = strlen(m->date) > 5 ? m->date + 5 : m->date;
        printf("  %3d  %-2s %-20.20s  %-22.22s  %-28.28s  %3s  %7ld\n", i + 1, m->unread ? "*" : "", d,
               m->peer, m->subject, m->natt ? "[+]" : "", m->size);
    }
    if (!nitems[fi]) printf("  (empty)\n");
    else if (fi == 0) printf("  (* = unread)\n");
}

static mi_t *pick(const char *fo, const char *num, int *fi_out)
{
    int fi = fidx(fo);
    if (fi < 0) { printf("  unknown folder '%s' (Inbox|Sent|Drafts|Trash)\n", fo); return NULL; }
    if (fetch_list(fi) < 0) return NULL;
    int n = atoi(num);
    if (n < 1 || n > nitems[fi]) { printf("  no message #%s in %s\n", num, FOLDERS[fi]); return NULL; }
    *fi_out = fi;
    return &items[fi][n - 1];
}

/* ---------------- fetch + parse one message ---------------- */
static int hdr_val(const char *l, const char *name, char *out, size_t n)
{
    size_t nl = strlen(name);
    if (strncasecmp(l, name, nl) != 0 || l[nl] != ':') return 0;
    const char *v = l + nl + 1;
    while (*v == ' ') v++;
    snprintf(out, n, "%s", v);
    return 1;
}

static void free_msg(msg_t *m) { free(m->body); m->body = NULL; }

static int fetch_msg(int fi, const char *id, msg_t *m)
{
    memset(m, 0, sizeof *m);
    if (sendcmd("RETR %s %s", FOLDERS[fi], id) != 250) { printf("  error: %s\n", resp); return -1; }
    size_t cap = 4096, len = 0;
    m->body = malloc(cap);
    m->body[0] = 0;
    char line[4096], xat[2048] = "";
    int in_hdr = 1;
    while (conn_readline(&C, line, sizeof line) >= 0) {
        if (!strcmp(line, ".")) break;
        char *l = line[0] == '.' ? line + 1 : line;
        if (in_hdr) {
            if (!*l) { in_hdr = 0; continue; }
            if (hdr_val(l, "Message-ID", m->mid, sizeof m->mid)) continue;
            if (hdr_val(l, "In-Reply-To", m->irt, sizeof m->irt)) continue;
            if (hdr_val(l, "From", m->from, sizeof m->from)) continue;
            if (hdr_val(l, "To", m->to, sizeof m->to)) continue;
            if (hdr_val(l, "Cc", m->cc, sizeof m->cc)) continue;
            if (hdr_val(l, "Bcc", m->bcc, sizeof m->bcc)) continue;
            if (hdr_val(l, "Subject", m->subj, sizeof m->subj)) continue;
            if (hdr_val(l, "Date", m->date, sizeof m->date)) continue;
            hdr_val(l, "X-Attachments", xat, sizeof xat);
        } else {
            size_t ll = strlen(l);
            while (len + ll + 2 > cap) { cap *= 2; m->body = realloc(m->body, cap); }
            memcpy(m->body + len, l, ll);
            len += ll;
            m->body[len++] = '\n';
            m->body[len] = 0;
        }
    }
    char *save = NULL;
    for (char *t = strtok_r(xat, ";", &save); t && m->natt < 16; t = strtok_r(NULL, ";", &save)) {
        char *c = strrchr(t, ':');
        long sz = 0;
        if (c) { *c = 0; sz = atol(c + 1); }
        snprintf(m->att[m->natt], sizeof m->att[0], "%s", t);
        m->attsz[m->natt] = sz;
        m->natt++;
    }
    return 0;
}

/* ---------------- read ---------------- */
static void cmd_read(const char *fo, const char *num)
{
    int fi;
    mi_t *mi = pick(fo, num, &fi);
    if (!mi) return;
    msg_t m;
    if (fetch_msg(fi, mi->id, &m) < 0) return;
    printf("\n  ------------------------------------------------------------\n");
    printf("  Message-ID : %s\n", m.mid);
    printf("  Date       : %s\n", m.date);
    printf("  From       : %s\n", m.from);
    printf("  To         : %s\n", m.to);
    if (m.cc[0]) printf("  Cc         : %s\n", m.cc);
    if (m.bcc[0]) printf("  Bcc        : %s\n", m.bcc);
    if (m.irt[0]) printf("  In-Reply-To: %s\n", m.irt);
    printf("  Subject    : %s\n", m.subj);
    for (int i = 0; i < m.natt; i++) printf("  Attachment [%d]: %s (%ld bytes)\n", i + 1, m.att[i], m.attsz[i]);
    printf("  ------------------------------------------------------------\n");
    for (char *p = m.body; *p;) {
        char *e = strchr(p, '\n');
        if (!e) e = p + strlen(p);
        printf("  %.*s\n", (int)(e - p), p);
        p = *e ? e + 1 : e;
    }
    printf("  ------------------------------------------------------------\n");
    if (m.natt) printf("  (use: save %s %s <filename|number> to download)\n", FOLDERS[fi], num);
    if (fi == 0) clogm("READ  message %s marked as read", mi->id);
    free_msg(&m);
}

/* ---------------- download an attachment (reading connection) ---------------- */
static long fetch_att(int fi, const char *id, const char *name, const char *dir, char *outpath, size_t on)
{
    if (sendcmd("GETATT %s %s %s", FOLDERS[fi], id, name) != 250) { printf("  error: %s\n", resp); return -1; }
    long size = atol(resp + 4);
    mkpath(dir);
    snprintf(outpath, on, "%s/%s", dir, name);
    FILE *f = fopen(outpath, "wb");
    char buf[65536];
    long left = size;
    while (left > 0) {
        size_t k = left > (long)sizeof buf ? sizeof buf : (size_t)left;
        if (conn_read_exact(&C, buf, k) < 0) { printf("  download interrupted\n"); if (f) fclose(f); return -1; }
        if (f) fwrite(buf, 1, k, f);
        left -= (long)k;
    }
    if (f) fclose(f);
    clogm("DOWNLOAD attachment %s saved to %s (%ld bytes)", name, outpath, size);
    return size;
}

static void cmd_save(const char *fo, const char *num, const char *which, const char *dir)
{
    int fi;
    mi_t *mi = pick(fo, num, &fi);
    if (!mi) return;
    char name[128];
    snprintf(name, sizeof name, "%s", which);
    if (isdigit((unsigned char)which[0])) {
        msg_t m;
        if (fetch_msg(fi, mi->id, &m) < 0) return;
        int k = atoi(which);
        if (k < 1 || k > m.natt) { printf("  no attachment #%s\n", which); free_msg(&m); return; }
        snprintf(name, sizeof name, "%s", m.att[k - 1]);
        free_msg(&m);
    }
    char path[512];
    long size = fetch_att(fi, mi->id, name, dir, path, sizeof path);
    if (size >= 0) printf("  saved %s (%ld bytes)\n", path, size);
}

/* ---------------- sending (SMTP-like connection) and drafts (IMAP-like connection) ---------------- */
static int upload_att(conn_t *c, const char *tag, const char *path)
{
    struct stat st;
    FILE *f = fopen(path, "rb");
    if (!f || stat(path, &st) < 0 || !S_ISREG(st.st_mode)) {
        printf("  cannot read %s\n", path);
        if (f) fclose(f);
        return -1;
    }
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    char name[128];
    snprintf(name, sizeof name, "%s", base);
    sanitize_name(name);
    if (ccmd(c, tag, "ATTACH %s %ld", name, (long)st.st_size) != 354) { printf("  error: %s\n", resp); fclose(f); return -1; }
    char buf[65536];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0)
        if (conn_write_all(c, buf, n) < 0) break;
    fclose(f);
    if (conn_readline(c, resp, sizeof resp) < 0 || atoi(resp) != 250) { printf("  attach failed: %s\n", resp); return -1; }
    clogm("%s ATTACH uploaded %s (%ld bytes)", tag, name, (long)st.st_size);
    return 0;
}

/* message text sent after DATA (final=0) or DRAFT (draft=1) */
static char *build_text(const out_t *o, int draft, size_t *len)
{
    char *buf = NULL;
    FILE *f = open_memstream(&buf, len);
    if (draft) fprintf(f, "To: %s\nCc: %s\nBcc: %s\n", o->to, o->cc, o->bcc);
    fprintf(f, "Subject: %s\n", o->subj);
    if (o->irt[0]) fprintf(f, "In-Reply-To: %s\n", o->irt);
    fprintf(f, "\n%s", o->body ? o->body : "");
    fclose(f);
    return buf;
}

/* save as draft through the READING (IMAP-like) connection */
static int do_draft(const out_t *o)
{
    for (int i = 0; i < o->np; i++)
        if (upload_att(&C, "IMAP", o->path[i]) < 0) { sendcmd("RSET"); return -1; }
    if (sendcmd("DRAFT") != 354) { printf("  error: %s\n", resp); sendcmd("RSET"); return -1; }
    size_t len;
    char *t = build_text(o, 1, &len);
    conn_send_text(&C, t, len);
    free(t);
    if (conn_readline(&C, resp, sizeof resp) < 0 || atoi(resp) != 250) { printf("  error: %s\n", resp); return -1; }
    clogm("IMAP REPLY %s", resp);
    return 0;
}

/* send through the SENDING (SMTP-like) connection; returns 0 on success */
static int do_send(const out_t *o, int save_on_fail)
{
    conn_t S;
    int ok = 0;
    int rc = open_conn(&S, g_sport, "SMTP");
    if (rc < 0) {
        printf("  cannot log in to the sending (SMTP) server%s\n", rc == -2 ? ": bad credentials" : "");
        goto failed;
    }
    if (scmd(&S, "MAIL FROM:<%s>", self) != 250) { printf("  error: %s\n", resp); goto failed_conn; }
    {
        const char *lists[3] = { o->to, o->cc, o->bcc };
        const char *types[3] = { "TO", "CC", "BCC" };
        int total = 0;
        for (int ty = 0; ty < 3; ty++) {
            char tmp[1024];
            snprintf(tmp, sizeof tmp, "%s", lists[ty]);
            char *save = NULL;
            for (char *t = strtok_r(tmp, ", ;", &save); t; t = strtok_r(NULL, ", ;", &save)) {
                if (scmd(&S, "RCPT %s:<%s>", types[ty], t) != 250) { printf("  %s: %s\n", t, resp); goto failed_conn; }
                total++;
            }
        }
        if (total == 0) { printf("  no recipients\n"); goto failed_conn; }
    }
    for (int i = 0; i < o->np; i++)
        if (upload_att(&S, "SMTP", o->path[i]) < 0) goto failed_conn;
    if (scmd(&S, "DATA") != 354) { printf("  error: %s\n", resp); goto failed_conn; }
    {
        size_t len;
        char *t = build_text(o, 0, &len);
        conn_send_text(&S, t, len);
        free(t);
    }
    if (conn_readline(&S, resp, sizeof resp) < 0 || atoi(resp) != 250) { printf("  error: %s\n", resp); goto failed_conn; }
    clogm("SMTP REPLY %s", resp);
    ok = 1;
    scmd(&S, "QUIT");
    conn_close(&S);
    return 0;

failed_conn:
    scmd(&S, "QUIT");
    conn_close(&S);
failed:
    (void)ok;
    if (save_on_fail) {
        printf("  Message could not be sent - saving it in Drafts so nothing is lost.\n");
        if (do_draft(o) == 0) printf("  Draft saved (see: list drafts).\n");
    }
    return -1;
}

static void cleanup_out(out_t *o)
{
    for (int i = 0; i < o->np; i++) if (o->is_tmp[i]) unlink(o->path[i]);
    free(o->body);
    o->body = NULL;
    o->np = 0;
}

static int count_addrs(const char *list, int *bad)
{
    char tmp[1024];
    snprintf(tmp, sizeof tmp, "%s", list);
    int n = 0;
    char *save = NULL;
    for (char *t = strtok_r(tmp, ", ;", &save); t; t = strtok_r(NULL, ", ;", &save)) {
        if (!valid_addr(t, NULL, NULL)) { printf("  invalid address '%s' (format: user#domain)\n", t); *bad = 1; }
        n++;
    }
    return n;
}

/* shared by compose, reply, replyall and forward.
 * Defaults pre-fill the prompts (Enter accepts). quote is appended after the typed body.
 * o may already hold attachments (forward). */
static void compose_flow(const char *dto, const char *dcc, const char *dsubj, const char *irt,
                         const char *quote, out_t *o)
{
    char line[4096];
    printf("\n  ---- New Message ----\n");
    if (!prompt_def("  To  ", o->to, sizeof o->to, dto)) { cleanup_out(o); return; }
    if (!prompt_def("  Cc  ", o->cc, sizeof o->cc, dcc)) { cleanup_out(o); return; }
    if (!prompt_def("  Bcc ", o->bcc, sizeof o->bcc, "")) { cleanup_out(o); return; }
    if (!prompt_def("  Subject", o->subj, sizeof o->subj, dsubj)) { cleanup_out(o); return; }
    snprintf(o->irt, sizeof o->irt, "%s", irt ? irt : "");

    int bad = 0;
    int total = count_addrs(o->to, &bad) + count_addrs(o->cc, &bad) + count_addrs(o->bcc, &bad);
    if (bad) { printf("  Message not sent.\n"); cleanup_out(o); return; }

    for (int i = 0; i < o->np; i++) printf("  attached (from original) %s\n", strrchr(o->path[i], '/') + 1);
    for (;;) {
        char path[512];
        if (!prompt("  Attach file path (blank = done): ", path, sizeof path)) break;
        if (!path[0]) break;
        struct stat st;
        if (stat(path, &st) < 0 || !S_ISREG(st.st_mode)) { printf("  cannot read %s (not a regular file)\n", path); continue; }
        if (o->np >= MAXA) { printf("  too many attachments\n"); continue; }
        snprintf(o->path[o->np], sizeof o->path[0], "%s", path);
        o->is_tmp[o->np++] = 0;
        printf("  attached %s (%ld bytes)\n", path, (long)st.st_size);
    }

    printf("  Body  ('.' = send,  '.draft' = save as draft,  '.cancel' = discard):\n");
    size_t cap = 8192, len = 0;
    char *text = malloc(cap);
    text[0] = 0;
    int action = 2;   /* 0 send, 1 draft, 2 cancel */
    while (prompt("  > ", line, sizeof line)) {
        if (!strcmp(line, ".")) { action = 0; break; }
        if (!strcmp(line, ".draft")) { action = 1; break; }
        if (!strcmp(line, ".cancel")) { action = 2; break; }
        size_t ll = strlen(line);
        while (len + ll + 2 > cap) { cap *= 2; text = realloc(text, cap); }
        memcpy(text + len, line, ll);
        len += ll;
        text[len++] = '\n';
        text[len] = 0;
    }
    if (action == 2) {
        free(text);
        printf("  Message discarded.\n");
        clogm("COMPOSE discarded \"%s\"", o->subj);
        cleanup_out(o);
        return;
    }
    if (quote && quote[0]) {
        size_t ql = strlen(quote);
        while (len + ql + 4 > cap) { cap *= 2; text = realloc(text, cap); }
        text[len++] = '\n';
        memcpy(text + len, quote, ql);
        len += ql;
        text[len] = 0;
    }
    o->body = text;

    if (action == 1) {
        int ok = do_draft(o) == 0;
        if (ok) printf("  Draft saved (see: list drafts).\n");
        clogm("COMPOSE message \"%s\" draft %s", o->subj, ok ? "OK" : "FAILED");
    } else if (total == 0) {
        printf("  No recipients - saving as a draft instead.\n");
        if (do_draft(o) == 0) printf("  Draft saved (see: list drafts).\n");
    } else {
        int ok = do_send(o, 1) == 0;
        if (ok) printf("  Message sent.\n");
        clogm("COMPOSE message \"%s\" send %s", o->subj, ok ? "OK" : "FAILED (saved as draft)");
    }
    cleanup_out(o);
}

static void cmd_compose(void)
{
    out_t o;
    memset(&o, 0, sizeof o);
    compose_flow("", "", "", "", "", &o);
}

/* build "On <date>, <from> wrote:" + "> quoted lines" */
static char *make_quote(const msg_t *m)
{
    char *out = NULL;
    size_t olen = 0;
    FILE *f = open_memstream(&out, &olen);
    fprintf(f, "On %s, %s wrote:\n", m->date, m->from);
    for (const char *p = m->body; *p;) {
        const char *e = strchr(p, '\n');
        if (!e) e = p + strlen(p);
        fprintf(f, "> %.*s\n", (int)(e - p), p);
        p = *e ? e + 1 : e;
    }
    fclose(f);
    return out;
}

static void add_unique(char *out, size_t n, const char *addr)
{
    if (strstr(out, addr)) return;
    if (out[0]) strncat(out, ", ", n - strlen(out) - 1);
    strncat(out, addr, n - strlen(out) - 1);
}

static void cmd_reply(const char *fo, const char *num, int all)
{
    int fi;
    mi_t *mi = pick(fo, num, &fi);
    if (!mi) return;
    msg_t m;
    if (fetch_msg(fi, mi->id, &m) < 0) return;
    char primary[512], cc[1024] = "", subj[640];
    snprintf(primary, sizeof primary, "%s", strcmp(m.from, self) ? m.from : m.to);
    if (all) {
        /* everyone visible in To/Cc except me and the primary recipient (Bcc is never exposed) */
        char tmp[1100];
        snprintf(tmp, sizeof tmp, "%s, %s", m.to, m.cc);
        char *save = NULL;
        for (char *t = strtok_r(tmp, ", ", &save); t; t = strtok_r(NULL, ", ", &save))
            if (strcmp(t, self) != 0 && !strstr(primary, t)) add_unique(cc, sizeof cc, t);
    }
    if (strncasecmp(m.subj, "Re:", 3) != 0) snprintf(subj, sizeof subj, "Re: %s", m.subj);
    else snprintf(subj, sizeof subj, "%s", m.subj);
    char *q = make_quote(&m);
    printf("\n  Replying to: %s  (In-Reply-To %s)\n", m.subj, m.mid);
    out_t o;
    memset(&o, 0, sizeof o);
    compose_flow(primary, cc, subj, m.mid, q, &o);
    free(q);
    free_msg(&m);
}

static void cmd_forward(const char *fo, const char *num)
{
    int fi;
    mi_t *mi = pick(fo, num, &fi);
    if (!mi) return;
    msg_t m;
    if (fetch_msg(fi, mi->id, &m) < 0) return;
    char subj[640];
    if (strncasecmp(m.subj, "Fwd:", 4) != 0) snprintf(subj, sizeof subj, "Fwd: %s", m.subj);
    else snprintf(subj, sizeof subj, "%s", m.subj);
    char *q = NULL;
    size_t ql = 0;
    FILE *f = open_memstream(&q, &ql);
    fprintf(f, "---------- Forwarded message ----------\nFrom: %s\nDate: %s\nSubject: %s\nTo: %s\n\n%s",
            m.from, m.date, m.subj, m.to, m.body);
    fclose(f);
    out_t o;
    memset(&o, 0, sizeof o);
    /* a real client downloads the original attachments (reading port) and re-uploads them (sending port) */
    for (int i = 0; i < m.natt && o.np < MAXA; i++)
        if (fetch_att(fi, mi->id, m.att[i], TMPD, o.path[o.np], sizeof o.path[0]) >= 0) o.is_tmp[o.np++] = 1;
    compose_flow("", "", subj, "", q, &o);
    free(q);
    free_msg(&m);
}

static void cmd_senddraft(const char *num)
{
    int fi;
    mi_t *mi = pick("drafts", num, &fi);
    if (!mi) return;
    msg_t m;
    if (fetch_msg(fi, mi->id, &m) < 0) return;
    out_t o;
    memset(&o, 0, sizeof o);
    snprintf(o.to, sizeof o.to, "%s", m.to);
    snprintf(o.cc, sizeof o.cc, "%s", m.cc);
    snprintf(o.bcc, sizeof o.bcc, "%s", m.bcc);
    snprintf(o.subj, sizeof o.subj, "%s", m.subj);
    snprintf(o.irt, sizeof o.irt, "%s", m.irt);
    o.body = strdup(m.body);
    for (int i = 0; i < m.natt && o.np < MAXA; i++)
        if (fetch_att(fi, mi->id, m.att[i], TMPD, o.path[o.np], sizeof o.path[0]) >= 0) o.is_tmp[o.np++] = 1;
    if (do_send(&o, 0) == 0) {
        sendcmd("DELE Drafts %s", mi->id);
        printf("  Draft sent and removed from Drafts.\n");
        clogm("DRAFT sent: %s", mi->id);
    } else printf("  Draft not sent (it stays in Drafts).\n");
    cleanup_out(&o);
    free_msg(&m);
}

static void cmd_mark(const char *fo, const char *num, const char *what)
{
    int fi;
    mi_t *mi = pick(fo, num, &fi);
    if (!mi) return;
    sendcmd("FLAG %s %s %s", FOLDERS[fi], mi->id, what);
    printf("  %s\n", strlen(resp) > 4 ? resp + 4 : resp);
}

/* ---------------- threads (1, 1.1, 1.1.1 ...) ---------------- */
typedef struct { int fi, n; mi_t *m; int parent; } th_t;

static int th_cmp(const void *a, const void *b)
{
    return strcmp(((const th_t *)a)->m->id, ((const th_t *)b)->m->id);
}

static void th_print(th_t *t, int n, int idx, const char *prefix, int depth)
{
    char who[220];
    if (t[idx].fi == 1) snprintf(who, sizeof who, "to %s", t[idx].m->peer);
    else snprintf(who, sizeof who, "%s", t[idx].m->peer);
    printf("  %-8s%*s%c %-24.24s %-28.28s [%s %d]\n", prefix, depth * 2, "",
           t[idx].m->unread ? '*' : ' ', who, t[idx].m->subject, FOLDERS[t[idx].fi], t[idx].n);
    int c = 0;
    for (int j = 0; j < n; j++) {
        if (t[j].parent != idx) continue;
        char np[96];
        c++;
        snprintf(np, sizeof np, "%s.%d", prefix, c);
        th_print(t, n, j, np, depth + 1);
    }
}

static void cmd_threads(void)
{
    if (fetch_list(0) < 0 || fetch_list(1) < 0) return;
    int total = nitems[0] + nitems[1];
    if (total == 0) { printf("  (no messages)\n"); return; }
    th_t *t = calloc((size_t)total, sizeof(th_t));
    int n = 0;
    for (int f = 0; f < 2; f++)
        for (int i = 0; i < nitems[f]; i++) { t[n].fi = f; t[n].n = i + 1; t[n].m = &items[f][i]; n++; }
    qsort(t, (size_t)n, sizeof(th_t), th_cmp);
    for (int i = 0; i < n; i++) {
        t[i].parent = -1;
        if (!t[i].m->irt[0]) continue;
        for (int j = 0; j < i; j++)
            if (!strcmp(t[j].m->mid, t[i].m->irt)) { t[i].parent = j; break; }
    }
    printf("\n  == Conversations (Inbox + Sent) ==\n");
    int r = 0;
    for (int i = 0; i < n; i++) {
        if (t[i].parent != -1) continue;
        char p[32];
        snprintf(p, sizeof p, "%d", ++r);
        th_print(t, n, i, p, 0);
    }
    printf("  (open a message with: read <folder> <number shown in brackets>)\n");
    free(t);
}

/* ---------------- search ---------------- */
static void cmd_search(const char *text)
{
    if (sendcmd("SEARCH %s", text) != 211) { printf("  error: %s\n", resp); return; }
    printf("\n  == Search results for \"%s\" (%s) ==\n", text, resp + 4);
    char line[4096];
    while (conn_readline(&C, line, sizeof line) >= 0) {
        if (!strcmp(line, ".")) break;
        char *f[4];
        char *p = line;
        int k;
        for (k = 0; k < 4; k++) {
            f[k] = p;
            char *q = strchr(p, '|');
            if (!q) break;
            *q = 0;
            p = q + 1;
        }
        if (k < 4) continue;
        printf("  [%s] %-22.22s %-20.20s %s\n", f[0], f[2], strlen(f[3]) > 5 ? f[3] + 5 : f[3], p);
    }
}

static void help(void)
{
    printf("\n  folders                           folder pane with counts (and unread)\n"
           "  list [Inbox|Sent|Drafts|Trash]    list messages (default Inbox, * = unread)\n"
           "  read <folder> <n>                 open message n (marks it read)\n"
           "  mark <folder> <n> read|unread     change the read/unread flag\n"
           "  compose                           new message (To/Cc/Bcc/Subject/attachments/body)\n"
           "  reply <folder> <n>                reply to the sender (keeps the thread)\n"
           "  replyall <folder> <n>             reply to everyone (Bcc never exposed)\n"
           "  forward <folder> <n>              forward with the original attachments\n"
           "  threads                           conversation tree: 1, 1.1, 1.1.1 ...\n"
           "  senddraft <n>                     send a saved draft (see: list drafts)\n"
           "  save <folder> <n> <name|#> [dir]  download attachment (default dir: downloads)\n"
           "  del <folder> <n>                  move to Trash (Trash and Drafts: delete forever)\n"
           "  search <text>                     search everything\n"
           "  search subject <text>             search by subject\n"
           "  search id <message-id>            search by Message-ID\n"
           "  quit\n"
           "\n  Sending uses the SMTP-like port (%d); reading, search, delete and drafts use the IMAP-like port (%d).\n"
           "  While writing: end the body with  .  to send,  .draft  to save, .cancel to discard\n",
           g_sport, g_rport);
}

static void read_password(char *pw, size_t n)
{
    struct termios old, nw;
    int tty = isatty(0);
    printf("Password: ");
    fflush(stdout);
    if (tty) { tcgetattr(0, &old); nw = old; nw.c_lflag &= ~(tcflag_t)ECHO; tcsetattr(0, TCSANOW, &nw); }
    if (!fgets(pw, (int)n, stdin)) pw[0] = 0;
    if (tty) { tcsetattr(0, TCSANOW, &old); printf("\n"); }
    pw[strcspn(pw, "\r\n")] = 0;
}

int main(int argc, char **argv)
{
    int opt, have_s = 0, have_p = 0, have_r = 0;
    self[0] = 0;
    while ((opt = getopt(argc, argv, "s:p:r:u:w:T")) != -1) {
        switch (opt) {
        case 's': snprintf(g_host, sizeof g_host, "%s", optarg); have_s = 1; break;
        case 'p': g_sport = atoi(optarg); have_p = 1; break;
        case 'r': g_rport = atoi(optarg); have_r = 1; break;
        case 'u': snprintf(self, sizeof self, "%s", optarg); break;
        case 'w': snprintf(g_pass, sizeof g_pass, "%s", optarg); break;
        case 'T': break;   /* TLS is automatic; flag kept for old scripts */
        default:
            fprintf(stderr, "usage: %s [-s server] [-p sending_port] [-r reading_port] [-u user#domain] [-w password]\n", argv[0]);
            return 1;
        }
    }
    char tmp[128];
    printf("\n--- MiniMail login ---\n");
    if (!have_s && prompt("Mail server IP [127.0.0.1]: ", tmp, sizeof tmp) && tmp[0]) snprintf(g_host, sizeof g_host, "%s", tmp);
    if (!have_p && prompt("Sending (SMTP) port [2525]: ", tmp, sizeof tmp) && tmp[0]) g_sport = atoi(tmp);
    if (!have_r) {
        int def = g_sport >= 2525 && g_sport < 2535 ? 1430 + (g_sport - 2525) : 1430;
        char lab[96];
        snprintf(lab, sizeof lab, "Reading (IMAP) port [%d]: ", def);
        g_rport = def;
        if (!have_p && prompt(lab, tmp, sizeof tmp) && tmp[0]) g_rport = atoi(tmp);   /* with -p given, use the default silently */
    }
    if (!self[0]) { if (!prompt("Email (user#domain): ", self, sizeof self)) return 1; }
    if (!valid_addr(self, NULL, NULL)) { fprintf(stderr, "Address must look like user#domain (no '@')\n"); return 1; }
    {
        char u[64], d[128];
        valid_addr(self, u, d);
        snprintf(self, sizeof self, "%s#%s", u, d);
    }
    if (!g_pass[0]) read_password(g_pass, sizeof g_pass);

    {
        char lf[300];
        snprintf(lf, sizeof lf, "client_%s.log", self);
        clog = fopen(lf, "a");
    }
    cctx = tls_client_ctx();
    clogm("SESSION start: %s sending port %d, reading port %d, user %s", g_host, g_sport, g_rport, self);
    int rc = open_conn(&C, g_rport, "IMAP");
    if (rc == -2) {
        fprintf(stderr, "\nLOGIN FAILED: wrong email or password.\n");
        clogm("LOGIN FAILED for %s", self);
        return 1;
    }
    if (rc < 0) return 1;
    clogm("LOGIN OK for %s", self);

    printf("\n=====================================================================\n");
    printf("  MiniMail  |  %s  |  %s  |  %s\n", self, g_host, C.ssl ? SSL_get_version(C.ssl) : "no TLS (plain TCP)");
    printf("  sending (SMTP) port %d   |   reading (IMAP) port %d\n", g_sport, g_rport);
    printf("=====================================================================\n");
    show_folders();
    show_list(0);

    char line[1024];
    while (prompt("\nmail> ", line, sizeof line)) {
        char *save = NULL;
        if (line[0]) clogm("USER  command: %s", line);
        char *cmd = strtok_r(line, " ", &save);
        if (!cmd) continue;
        char *a1 = strtok_r(NULL, " ", &save);
        char *a2 = strtok_r(NULL, " ", &save);
        char *a3 = strtok_r(NULL, " ", &save);
        char *a4 = strtok_r(NULL, " ", &save);
        if (!strcasecmp(cmd, "quit") || !strcasecmp(cmd, "exit")) break;
        else if (!strcasecmp(cmd, "help")) help();
        else if (!strcasecmp(cmd, "folders")) show_folders();
        else if (!strcasecmp(cmd, "list")) {
            int fi = a1 ? fidx(a1) : 0;
            if (fi < 0) printf("  unknown folder\n"); else show_list(fi);
        } else if (!strcasecmp(cmd, "read")) {
            if (a1 && a2) cmd_read(a1, a2); else printf("  usage: read <folder> <n>\n");
        } else if (!strcasecmp(cmd, "save")) {
            if (a1 && a2 && a3) cmd_save(a1, a2, a3, a4 ? a4 : "downloads");
            else printf("  usage: save <folder> <n> <filename|number> [dir]\n");
        } else if (!strcasecmp(cmd, "compose")) cmd_compose();
        else if (!strcasecmp(cmd, "reply") || !strcasecmp(cmd, "replyall")) {
            if (a1 && a2) cmd_reply(a1, a2, !strcasecmp(cmd, "replyall"));
            else printf("  usage: %s <folder> <n>\n", cmd);
        } else if (!strcasecmp(cmd, "forward")) {
            if (a1 && a2) cmd_forward(a1, a2); else printf("  usage: forward <folder> <n>\n");
        } else if (!strcasecmp(cmd, "threads")) cmd_threads();
        else if (!strcasecmp(cmd, "senddraft")) {
            if (a1) cmd_senddraft(a1); else printf("  usage: senddraft <n>   (see: list drafts)\n");
        } else if (!strcasecmp(cmd, "mark")) {
            if (a1 && a2 && a3 && (!strcasecmp(a3, "read") || !strcasecmp(a3, "unread"))) cmd_mark(a1, a2, a3);
            else printf("  usage: mark <folder> <n> read|unread\n");
        } else if (!strcasecmp(cmd, "del")) {
            int fi;
            mi_t *m = (a1 && a2) ? pick(a1, a2, &fi) : NULL;
            if (!a1 || !a2) printf("  usage: del <folder> <n>\n");
            else if (m) {
                sendcmd("DELE %s %s", FOLDERS[fi], m->id);
                printf("  %s\n", resp + 4);
            }
        } else if (!strcasecmp(cmd, "search")) {
            if (!a1) { printf("  usage: search <text>\n"); continue; }
            char q[512];
            snprintf(q, sizeof q, "%s%s%s%s%s%s%s", a1, a2 ? " " : "", a2 ? a2 : "", a3 ? " " : "",
                     a3 ? a3 : "", a4 ? " " : "", a4 ? a4 : "");
            cmd_search(q);
        } else printf("  unknown command (type 'help')\n");
    }
    sendcmd("QUIT");
    clogm("SESSION end");
    conn_close(&C);
    return 0;
}

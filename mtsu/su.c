/*
 * ic-su v5 -- su with per-UID authorization + REAL PTY for interactive shells.
 *
 * v4 problem: the daemon dup2'd the socket straight onto sh's stdio.  sh sees
 * no tty -> runs non-interactive (no prompt, no line editing, no job control),
 * AND the daemon's blocking MSG_PEEK waited for the user's first keystroke
 * while the terminal waited for a prompt -> deadlock.  File management worked
 * because libsu uses `su -c "cmd"` (one-shot, no tty needed); the built-in
 * terminal uses interactive `su` and died.
 *
 * v5 fix: a 1-byte mode header distinguishes one-shot ('c') from interactive
 * ('i').  For 'i' the daemon allocates a real PTY (/dev/ptmx), runs sh -i on
 * the slave as its controlling terminal, and full-duplex relays the socket to
 * the master.  The client puts its own stdin in raw mode so echo/line editing
 * come from the single daemon-side PTY (no double echo).
 *
 * Authorization (unchanged from v4):
 *   whitelist file absent -> allow all; present -> only listed uids (+root/shell)
 *   every request is logged for the app's ROOT authorization page.
 *
 * Modes:
 *   su --internal-daemon   start root daemon (background, setsid)
 *   su --probe             fork -> setuid(2000) -> `su -c "id -u"`
 *   su -c "cmd"            one-shot root command (mode 'c')
 *   su                     interactive root shell on a real PTY (mode 'i')
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <fcntl.h>
#include <termios.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <signal.h>

#define SOCK       "/data/local/tmp/.ic-sud.sock"
#define ALLOW_FILE "/data/local/tmp/ic-su-allow.txt"
#define REQ_LOG    "/data/local/tmp/ic-su-requests.log"
#ifndef SHELL
#define SHELL "/system/bin/sh"
#endif

/* Real uid of the socket peer, read from /proc/<pid>/status (real uid), not
 * the ucred euid, so a setuid su cannot spoof "root" to the daemon. */
static uid_t peer_uid(int fd)
{
    struct ucred cr;
    socklen_t len = sizeof(cr);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &len) == 0) {
        char path[64], line[256];
        snprintf(path, sizeof(path), "/proc/%d/status", (int)cr.pid);
        FILE *f = fopen(path, "r");
        if (f) {
            while (fgets(line, sizeof(line), f)) {
                if (!strncmp(line, "Uid:", 4)) {
                    uid_t ruid = (uid_t)-1;
                    sscanf(line + 4, "%u", &ruid);
                    fclose(f);
                    if (ruid != (uid_t)-1) return ruid;
                    break;
                }
            }
            fclose(f);
        }
        return cr.uid;
    }
    return (uid_t)-1;
}

/* 1 = allowed, 0 = denied.  Missing whitelist => allow all (compat). */
static int is_authorized(uid_t uid)
{
    if (uid == 0 || uid == 2000) return 1;   /* root & shell: internal callers */
    FILE *f = fopen(ALLOW_FILE, "r");
    if (!f) return 1;
    int ok = 0;
    char line[64];
    while (fgets(line, sizeof(line), f)) {
        uid_t u;
        if (sscanf(line, "%u", &u) == 1) {
            if (u == uid) { ok = 1; break; }
        }
    }
    fclose(f);
    return ok;
}

static void log_request(uid_t uid, int allowed, const char *cmd)
{
    FILE *f = fopen(REQ_LOG, "a");
    if (!f) return;
    time_t now = time(NULL);
    struct tm *tm = localtime(&now);
    char clean[160];
    size_t j = 0;
    if (cmd) for (size_t i = 0; cmd[i] && j < sizeof(clean) - 1; i++)
        if (cmd[i] != '\n' && cmd[i] != '\r') clean[j++] = cmd[i];
    clean[j] = '\0';
    fprintf(f, "%02d:%02d:%02d uid=%u %s cmd=%.120s\n",
            tm->tm_hour, tm->tm_min, tm->tm_sec, uid,
            allowed ? "ALLOW" : "DENY", j ? clean : "-");
    fclose(f);
}

/* full-duplex relay between two fds (socket<->socket, or socket<->pty master) */
static void relay_fds(int a, int b)
{
    char buf[8192];
    fd_set rset;
    for (;;) {
        FD_ZERO(&rset);
        FD_SET(a, &rset);
        FD_SET(b, &rset);
        int maxfd = (a > b ? a : b) + 1;
        int r = select(maxfd, &rset, NULL, NULL, NULL);
        if (r < 0) { if (errno == EINTR) continue; break; }
        if (FD_ISSET(a, &rset)) {
            int n = read(a, buf, sizeof(buf));
            if (n <= 0) break;
            int off = 0;
            while (off < n) {
                int w = write(b, buf + off, (size_t)(n - off));
                if (w <= 0) return;
                off += w;
            }
        }
        if (FD_ISSET(b, &rset)) {
            int n = read(b, buf, sizeof(buf));
            if (n <= 0) break;
            int off = 0;
            while (off < n) {
                int w = write(a, buf + off, (size_t)(n - off));
                if (w <= 0) return;
                off += w;
            }
        }
    }
}

/* ---------- daemon: a root shell server for the whole boot session ---------- */
static int daemon_main(void)
{
    setsid();
    pid_t p = fork();
    if (p > 0) return 0;      /* parent (exploit worker) returns immediately */
    if (p < 0) return 1;

    umask(0);
    unlink(SOCK);
    int ls = socket(AF_UNIX, SOCK_STREAM, 0);
    if (ls < 0) return 2;
    struct sockaddr_un a;
    memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    strncpy(a.sun_path, SOCK, sizeof(a.sun_path) - 1);
    if (bind(ls, (struct sockaddr *)&a, sizeof(a)) < 0) return 3;
    chmod(SOCK, 0777);
    if (listen(ls, 32) < 0) return 4;
    signal(SIGCHLD, SIG_IGN);

    for (;;) {
        int c = accept(ls, NULL, NULL);
        if (c < 0) continue;
        pid_t q = fork();
        if (q != 0) { close(c); continue; }

        uid_t uid = peer_uid(c);

        /* Read the 1-byte mode header the client sends right after connect. */
        char mode = 'c';
        {
            unsigned char mb = 0;
            ssize_t got = recv(c, &mb, 1, MSG_WAITALL);
            if (got == 1 && (mb == 'i' || mb == 'c' || mb == 'p')) mode = (char)mb;
        }

        /* Peek the command for the log WITHOUT consuming it.  One-shot
         * clients send the command immediately; interactive clients send
         * nothing until the user types, so use MSG_DONTWAIT there. */
        char peek[256];
        int pn = 0;
        if (mode == 'c') {
            pn = (int)recv(c, peek, sizeof(peek) - 1, MSG_PEEK);
        } else {
            pn = (int)recv(c, peek, sizeof(peek) - 1, MSG_PEEK | MSG_DONTWAIT);
        }
        if (pn < 0) pn = 0;
        peek[pn] = '\0';
        if (mode == 'i') {
            log_request(uid, is_authorized(uid), "interactive shell (pty)");
        } else if (mode == 'p') {
            log_request(uid, is_authorized(uid), "pipe shell (libsu)");
        } else {
            log_request(uid, is_authorized(uid), peek);
        }

        int allowed = is_authorized(uid);
        if (!allowed) {
            const char *deny = "su: permission denied (uid not in superuser list)\n";
            write(c, deny, strlen(deny));
            close(c);
            close(ls);
            _exit(0);
        }

        if (mode == 'i') {
            /* Interactive shell on a REAL PTY so sh runs interactively. */
            int master = posix_openpt(O_RDWR | O_NOCTTY);
            char sname[64] = {0};
            if (master >= 0) {
                grantpt(master);
                if (unlockpt(master) != 0 ||
                    ptsname_r(master, sname, sizeof(sname)) != 0) {
                    close(master);
                    master = -1;
                }
            }
            if (master < 0) {
                /* /dev/ptmx unavailable: degrade to socket stdio (v4 way). */
                dup2(c, 0); dup2(c, 1); dup2(c, 2);
                close(c); close(ls);
                setgroups(0, NULL); setgid(0); setuid(0);
                setenv("TERM", "xterm", 1);
                execl(SHELL, "sh", "-i", (char *)NULL);
                _exit(127);
            }
            pid_t sh = fork();
            if (sh == 0) {
                setsid();
                int slave = open(sname, O_RDWR);
                if (slave >= 0) {
                    ioctl(slave, TIOCSCTTY, 0);
                    dup2(slave, 0); dup2(slave, 1); dup2(slave, 2);
                    close(slave);
                }
                close(master); close(c); close(ls);
                setgroups(0, NULL); setgid(0); setuid(0);
                setenv("TERM", "xterm", 1);
                setenv("HOME", "/data/local/tmp", 1);
                execl(SHELL, "sh", "-i", (char *)NULL);
                _exit(127);
            }
            /* relay socket <-> pty master; shell lives on the slave. */
            relay_fds(c, master);
            close(master);
            close(c);
            close(ls);
            _exit(0);
        }

        /* One-shot command: sh reads its script from the socket as before. */
        dup2(c, 0); dup2(c, 1); dup2(c, 2);
        close(c);
        close(ls);
        setgroups(0, NULL);
        setgid(0);
        setuid(0);
        execl(SHELL, "sh", (char *)NULL);
        _exit(127);
    }
    return 0;
}

/* ---------- probe: what uid does an unprivileged caller actually get? ---------- */
static int probe_main(void)
{
    pid_t p = fork();
    if (p == 0) {
        setgroups(0, NULL);
        setgid(2000);
        if (setuid(2000) != 0) _exit(120);
        execl("/system/bin/su", "su", "-c", "id -u", (char *)NULL);
        _exit(121);
    }
    int st;
    waitpid(p, &st, 0);
    return 0;
}

/* ---------- client ---------- */
static int connect_daemon(void)
{
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) return -1;
    struct sockaddr_un a;
    memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    strncpy(a.sun_path, SOCK, sizeof(a.sun_path) - 1);
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(s);
        return -1;
    }
    return s;
}

/* Treat `su -c sh` (a bare shell as the command) as interactive too, since
 * some terminals start a root shell that way rather than with plain `su`. */
static int is_bare_shell(const char *cmd)
{
    if (!cmd) return 0;
    while (*cmd == ' ' || *cmd == '\t') cmd++;
    const char *base = strrchr(cmd, '/');
    base = base ? base + 1 : cmd;
    if (strcmp(base, "sh") && strcmp(base, "bash") &&
        strcmp(base, "mksh") && strcmp(base, "ash")) return 0;
    /* allow trailing whitespace and harmless interactive flags only */
    const char *p = base + strlen(base);
    while (*p) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        if (*p == '-' && (p[1] == 'i' || p[1] == 'l')) { p += 2; continue; }
        return 0;
    }
    return 1;
}

static int run_client(const char *shell, const char *cmd)
{
    int s = connect_daemon();
    if (s >= 0) {
        /* mode header: 'c' one-shot, 'i' interactive PTY (terminal emulator),
         * 'p' plain pipe shell (libsu: stdin is a pipe, PTY echo would break
         * its output parsing).  isatty(0) tells the two apart. */
        char mode = cmd ? 'c' : (isatty(0) ? 'i' : 'p');
        if (write(s, &mode, 1) != 1) { close(s); s = -1; }
        else if (cmd) {
            size_t n = strlen(cmd);
            char *line = malloc(n + 8);
            if (line) {
                memcpy(line, cmd, n);
                memcpy(line + n, "\nexit\n", 6);
                line[n + 6] = '\0';
                write(s, line, n + 6);
                free(line);
            }
            shutdown(s, SHUT_WR);
            char buf[4096];
            int k;
            while ((k = read(s, buf, sizeof(buf))) > 0)
                write(1, buf, (size_t)k);
        } else {
            /* Put our own terminal in raw mode so the single daemon-side PTY
             * provides echo/line editing -- avoids double echo. */
            struct termios old, raw;
            int raw_on = 0;
            if (isatty(0) && tcgetattr(0, &old) == 0) {
                raw = old;
                cfmakeraw(&raw);
                if (tcsetattr(0, TCSANOW, &raw) == 0) raw_on = 1;
            }
            relay_fds(0, s);
            if (raw_on) tcsetattr(0, TCSANOW, &old);
        }
        close(s);
        return 0;
    }

    /* No daemon: rely on the file's setuid bit (valid after remount,su). */
    setgroups(0, NULL);
    setgid(0);
    setuid(0);
    if (cmd)
        execl(shell, "sh", "-c", cmd, (char *)NULL);
    else
        execl(shell, "sh", "-i", (char *)NULL);
    return 127;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "--internal-daemon"))
        return daemon_main();
    if (argc >= 2 && !strcmp(argv[1], "--probe"))
        return probe_main();

    const char *shell = SHELL;
    int i = 1;
    while (i < argc) {
        const char *arg = argv[i];
        /* A bare "-" (login shell) or "-l"/"--login" is still interactive.
         * Skipping it leaves no command, so main() falls through to the
         * interactive PTY path -- instead of running "-" as a command. */
        if (!strcmp(arg, "-") || !strcmp(arg, "-l") || !strcmp(arg, "--login")) {
            i++;
            continue;
        }
        if (!strcmp(arg, "-s") || !strcmp(arg, "--shell")) {
            if (i + 1 < argc) shell = argv[++i];
            i++;
            continue;
        }
        if (!strcmp(arg, "-c")) {
            if (i + 1 < argc) {
                if (is_bare_shell(argv[i + 1]))
                    return run_client(shell, NULL);  /* interactive PTY */
                return run_client(shell, argv[i + 1]);
            }
            return run_client(shell, NULL);
        }
        if (arg[0] == '-' && arg[1] != '\0') { i++; continue; }
        size_t cap = 8192, len = 0;
        char *joined = malloc(cap);
        if (!joined) return 125;
        joined[0] = '\0';
        for (int j = i; j < argc; j++) {
            size_t n = strlen(argv[j]);
            if (len + n + 2 > cap) break;
            if (len) joined[len++] = ' ';
            memcpy(joined + len, argv[j], n);
            len += n;
            joined[len] = '\0';
        }
        int bare = is_bare_shell(joined);
        int rc = run_client(shell, bare ? NULL : joined);
        free(joined);
        return rc;
    }
    return run_client(shell, NULL);
}

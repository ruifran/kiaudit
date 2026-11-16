/*
 * kiaudit-starter
 *
 * Startet den Python-Daemon als Kindprozess und bleibt selbst laufen.
 *
 * Warum ein eigenes Programm: eslogger verlangt Festplattenvollzugriff für den
 * "verantwortlichen" Prozess. Bei einem LaunchDaemon ist das das Programm, das
 * launchd startet. Wäre das /usr/bin/python3, hätte jedes Python-Skript, das
 * irgendwer als LaunchAgent/Daemon startet, Festplattenvollzugriff. So erhält
 * nur dieses kleine, root-eigene Programm das Recht, und es startet fest
 * verdrahtet nur kiaudit_daemon.py.
 *
 * Bauen (Phase 3):
 *   clang -O2 -Wall -o kiaudit-starter kiaudit-starter.c
 *   codesign -s - --identifier ch.kiaudit.starter kiaudit-starter
 */
#include <errno.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile pid_t kind = 0;

static void weiterleiten(int sig) {
    if (kind > 0) kill(kind, sig);
}

int main(void) {
    char *argv[] = {
        "/usr/bin/python3", "-I", "-B",
        "/Library/Application Support/KIAudit/bin/kiaudit_daemon.py",
        NULL
    };
    char *envp[] = {
        "PATH=/usr/bin:/bin:/usr/sbin:/sbin",
        "LANG=de_CH.UTF-8",
        "PYTHONIOENCODING=utf-8",
        NULL
    };

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = weiterleiten;   /* ohne SA_RESTART: waitpid wird unterbrochen */
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);

    pid_t p;
    int rc = posix_spawn(&p, argv[0], NULL, NULL, argv, envp);
    if (rc != 0) {
        fprintf(stderr, "kiaudit-starter: posix_spawn fehlgeschlagen: %s\n", strerror(rc));
        return 1;
    }
    kind = p;

    int status = 0;
    while (waitpid(p, &status, 0) < 0) {
        if (errno != EINTR) {
            perror("kiaudit-starter: waitpid");
            return 1;
        }
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
}

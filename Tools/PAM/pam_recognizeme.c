/*
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * pam_recognizeme — a PAM module that asks RecognizeMe.app for one live face check, so `sudo`
 * and other PAM services behave the way Touch ID does on machines that have it.
 *
 * The module never sees a template, a score or a spoof verdict: it sends the invoking account
 * name over the app's authenticated Unix socket and receives a bare "allow" or "deny".
 *
 * Placement: `auth sufficient /usr/local/lib/pam/pam_recognizeme.so.2` inside
 * /etc/pam.d/sudo_local (included by /etc/pam.d/sudo). Every failure path returns PAM_IGNORE,
 * so the password prompt stays available exactly as it would be without this module.
 *
 * No libpam headers are installed on macOS, so the six codes used here are declared locally.
 * Only libc is used: no link-time dependency on libpam is required.
 */

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <errno.h>
#include <pwd.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

typedef struct pam_handle pam_handle_t;

#define PAM_SUCCESS 0
#define PAM_IGNORE 25

#define RM_REPLY_MAX 16
#define RM_SEND_TIMEOUT_SECONDS 5
#define RM_RECV_TIMEOUT_SECONDS 60
#define RM_SOCKET_SUFFIX "/Library/Application Support/RecognizeMe/agent.sock"

/* Account names are joined into a JSON document, so anything outside this set is refused rather
 * than escaped: no real account name needs more, and sudo would have failed already. */
static int rm_is_plain_name(const char *value) {
    size_t length = 0;
    if (value == NULL || value[0] == '\0') {
        return 0;
    }
    for (const char *cursor = value; *cursor != '\0'; cursor++, length++) {
        char ch = *cursor;
        int plain = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                    (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-';
        if (!plain || length >= 64) {
            return 0;
        }
    }
    return 1;
}

/* The agent's socket lives in a directory that only the protected account may write to. A
 * different owner or a group/world-writable directory means someone else could answer instead of
 * the agent, so the module gives up and lets sudo ask for the password. */
static int rm_directory_is_private(const char *path, uid_t owner) {
    struct stat info;
    if (lstat(path, &info) != 0) {
        return 0;
    }
    if ((info.st_mode & S_IFMT) != S_IFDIR) {
        return 0;
    }
    if (info.st_uid != owner) {
        return 0;
    }
    if ((info.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        return 0;
    }
    return 1;
}

static int rm_connect(const char *socket_path, uid_t owner) {
    char directory[sizeof(((struct sockaddr_un *)0)->sun_path)];
    size_t directory_length = strlen(socket_path) - strlen("/agent.sock");
    if (directory_length == 0 || directory_length >= sizeof(directory)) {
        return -1;
    }
    memcpy(directory, socket_path, directory_length);
    directory[directory_length] = '\0';
    if (!rm_directory_is_private(directory, owner)) {
        return -1;
    }

    struct sockaddr_un address;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    if (strlen(socket_path) >= sizeof(address.sun_path)) {
        return -1;
    }
    strncpy(address.sun_path, socket_path, sizeof(address.sun_path) - 1);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }

    int no_sigpipe = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe, sizeof(no_sigpipe));

    struct timeval send_timeout = { RM_SEND_TIMEOUT_SECONDS, 0 };
    struct timeval recv_timeout = { RM_RECV_TIMEOUT_SECONDS, 0 };
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &send_timeout, sizeof(send_timeout));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &recv_timeout, sizeof(recv_timeout));

    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int rm_write_all(int fd, const char *bytes, size_t length) {
    size_t written = 0;
    while (written < length) {
        ssize_t chunk = write(fd, bytes + written, length - written);
        if (chunk < 0) {
            if (errno == EINTR) {
                continue;
            }
            return 0;
        }
        if (chunk == 0) {
            return 0;
        }
        written += (size_t)chunk;
    }
    return 1;
}

/* Reads one newline-terminated reply. The agent answers "allow", "deny" or "denied". */
static int rm_read_reply(int fd, char *reply, size_t capacity) {
    size_t used = 0;
    while (used + 1 < capacity) {
        ssize_t chunk = read(fd, reply + used, capacity - 1 - used);
        if (chunk < 0) {
            if (errno == EINTR) {
                continue;
            }
            return 0;
        }
        if (chunk == 0) {
            break;
        }
        used += (size_t)chunk;
        reply[used] = '\0';
        if (memchr(reply, '\n', used) != NULL) {
            break;
        }
    }
    reply[used] = '\0';
    char *newline = memchr(reply, '\n', used);
    if (newline != NULL) {
        *newline = '\0';
    }
    return used > 0;
}

/* Returns 1 only on an explicit "allow" from the agent.
 *
 * Exposed (not static) so Tools/PAM/verify_pam_wire.c can exercise the wire format against a stub
 * socket instead of a real camera: the module's job is the conversation, not the biometrics. */
int rm_ask_agent(const char *socket_path, uid_t owner, const char *account_name, const char *user_name) {
    if (!rm_is_plain_name(user_name) || !rm_is_plain_name(account_name)) {
        return 0;
    }
    /* The request must name the account that is actually running sudo. */
    if (strcmp(user_name, account_name) != 0) {
        return 0;
    }

    int fd = rm_connect(socket_path, owner);
    if (fd < 0) {
        return 0;
    }

    char request[256];
    int request_length = snprintf(request, sizeof(request),
                                  "{\"command\":\"pam.authenticate\",\"extra\":{\"service\":\"sudo\",\"user\":\"%s\"}}\n",
                                  user_name);
    if (request_length <= 0 || (size_t)request_length >= sizeof(request)) {
        close(fd);
        return 0;
    }

    int allowed = 0;
    if (rm_write_all(fd, request, (size_t)request_length)) {
        char reply[RM_REPLY_MAX];
        if (rm_read_reply(fd, reply, sizeof(reply))) {
            allowed = strcmp(reply, "allow") == 0;
        }
    }
    close(fd);
    return allowed;
}

/* Returns 1 only on an explicit "allow" from the agent. */
static int rm_request_biometric(const char *user_name) {
    /* sudo is setuid root, so the real UID is the account that ran it — the account PAM is
     * authenticating. Root itself has nothing to gain from a face check. */
    uid_t uid = getuid();
    if (uid == 0) {
        return 0;
    }

    struct passwd *account = getpwuid(uid);
    if (account == NULL || account->pw_dir == NULL || account->pw_name == NULL) {
        return 0;
    }

    char socket_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    int path_length = snprintf(socket_path, sizeof(socket_path), "%s%s", account->pw_dir, RM_SOCKET_SUFFIX);
    if (path_length <= 0 || (size_t)path_length >= sizeof(socket_path)) {
        return 0;
    }

    return rm_ask_agent(socket_path, uid, account->pw_name, user_name);
}

int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;

    struct passwd *account = getpwuid(getuid());
    if (account == NULL || account->pw_name == NULL) {
        return PAM_IGNORE;
    }
    return rm_request_biometric(account->pw_name) ? PAM_SUCCESS : PAM_IGNORE;
}

int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_IGNORE;
}

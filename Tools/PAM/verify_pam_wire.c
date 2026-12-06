/*
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * verify_pam_wire — exercises the PAM module's conversation with a stub agent socket, so the wire
 * format and the allow mapping are proven without a camera, a face or a real sudo install.
 *
 *   W1  "allow"  → the module reports success
 *   W2  "deny"   → the module reports failure (sudo falls back to the password)
 *   W3  "denied" → the module reports failure
 *   W4  "ok"     → the module reports failure (a plain IPC ack must never unlock sudo)
 *   W5  the agent closes the connection without replying → failure
 *   W6  no agent running at all → failure
 *   W7  the requested account is not the running account → failure, nothing is sent
 *   W8  a world-writable socket directory is refused even if the stub says "allow"
 *   W9  the request bytes name the sudo service and the account
 */

#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

int rm_ask_agent(const char *socket_path, uid_t owner, const char *account_name, const char *user_name);

typedef struct {
    const char *reply;      /* NULL means "accept, then close without replying" */
    int listen_fd;
    int received_request;   /* set by the thread */
    int request_matches;    /* set by the thread */
    char request[256];
} stub_state;

static int failures = 0;
static int passes = 0;

static void check(const char *name, int condition, const char *detail) {
    if (condition) {
        passes++;
        printf("  [PASS] %s\n", name);
    } else {
        failures++;
        printf("  [FAIL] %s%s%s\n", name, detail[0] ? " — " : "", detail);
    }
}

static void *stub_server(void *argument) {
    stub_state *state = (stub_state *)argument;
    int client = accept(state->listen_fd, NULL, NULL);
    if (client < 0) {
        return NULL;
    }
    ssize_t received = read(client, state->request, sizeof(state->request) - 1);
    if (received > 0) {
        state->request[received] = '\0';
        state->received_request = 1;
        state->request_matches =
            strstr(state->request, "\"command\":\"pam.authenticate\"") != NULL &&
            strstr(state->request, "\"service\":\"sudo\"") != NULL &&
            strstr(state->request, "\"user\":\"") != NULL &&
            state->request[received - 1] == '\n';
    }
    if (state->reply != NULL) {
        ssize_t ignored = write(client, state->reply, strlen(state->reply));
        (void)ignored;
    }
    close(client);
    return NULL;
}

static int prepare_socket(const char *path, stub_state *state, pthread_t *thread, int *listen_fd) {
    memset(state, 0, sizeof(*state));
    struct sockaddr_un address;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    strncpy(address.sun_path, path, sizeof(address.sun_path) - 1);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return 0;
    }
    if (bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0 || listen(fd, 1) != 0) {
        close(fd);
        return 0;
    }
    *listen_fd = fd;
    state->listen_fd = fd;
    return pthread_create(thread, NULL, stub_server, state) == 0;
}

/* Binds and listens without starting a server thread, so a case can prove that nothing arrived. */
static char g_socket_path[600];

static int prepare_listener(stub_state *state, int *listen_fd, int backlog) {
    memset(state, 0, sizeof(*state));
    struct sockaddr_un address;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    strncpy(address.sun_path, g_socket_path, sizeof(address.sun_path) - 1);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return 0;
    }
    if (bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0 || listen(fd, backlog) != 0) {
        close(fd);
        return 0;
    }
    state->listen_fd = fd;
    *listen_fd = fd;
    return 1;
}

/* Waits briefly for a queued connection: a refused request must leave the backlog empty. */
static int connection_is_queued(int listen_fd) {
    struct pollfd descriptor = { listen_fd, POLLIN, 0 };
    return poll(&descriptor, 1, 250) > 0;
}

int main(void) {
    char root[] = "/tmp/rmpam.XXXXXX";
    if (mkdtemp(root) == NULL) {
        printf("cannot create a temporary directory\n");
        return 1;
    }
    chmod(root, 0700);

    char support[512];
    char socket_path[600];
    snprintf(support, sizeof(support), "%s/Library/Application Support/RecognizeMe", root);
    snprintf(socket_path, sizeof(socket_path), "%s/agent.sock", support);
    snprintf(g_socket_path, sizeof(g_socket_path), "%s", socket_path);

    char command[700];
    snprintf(command, sizeof(command), "mkdir -p '%s' && chmod 0700 '%s' && chmod 0700 '%s/Library' '%s/Library/Application Support'",
             support, support, root, root);
    if (system(command) != 0) {
        printf("cannot prepare the stub socket directory\n");
        return 1;
    }

    const char *account = getpwuid(getuid())->pw_name;
    uid_t owner = getuid();

    printf("== PAM module wire verification ==\n");

    struct {
        const char *name;
        const char *reply;
        int expected;
    } cases[] = {
        { "W1 an \"allow\" reply is accepted", "allow\n", 1 },
        { "W2 a \"deny\" reply is refused", "deny\n", 0 },
        { "W3 a \"denied\" reply is refused", "denied\n", 0 },
        { "W4 a plain IPC \"ok\" reply is refused", "ok\n", 0 },
    };

    for (size_t index = 0; index < sizeof(cases) / sizeof(cases[0]); index++) {
        stub_state state;
        pthread_t thread;
        int listen_fd = -1;
        unlink(socket_path);
        if (!prepare_socket(socket_path, &state, &thread, &listen_fd)) {
            check(cases[index].name, 0, "stub socket could not start");
            continue;
        }
        state.reply = cases[index].reply;
        int result = rm_ask_agent(socket_path, owner, account, account);
        pthread_join(thread, NULL);
        char detail[128];
        snprintf(detail, sizeof(detail), "result=%d expected=%d", result, cases[index].expected);
        check(cases[index].name, result == cases[index].expected, detail);
        if (index == 0) {
            check("W9 the request names the sudo service and the account", state.request_matches, state.request);
        }
        close(listen_fd);
    }

    {
        stub_state state;
        pthread_t thread;
        int listen_fd = -1;
        unlink(socket_path);
        if (prepare_socket(socket_path, &state, &thread, &listen_fd)) {
            state.reply = NULL;
            int result = rm_ask_agent(socket_path, owner, account, account);
            pthread_join(thread, NULL);
            close(listen_fd);
            check("W5 a connection closed without a reply is refused", result == 0, "the module trusted silence");
        } else {
            check("W5 a connection closed without a reply is refused", 0, "stub socket could not start");
        }
    }

    {
        unlink(socket_path);
        int result = rm_ask_agent(socket_path, owner, account, account);
        check("W6 a missing agent socket is refused", result == 0, "the module answered without an agent");
    }

    {
        stub_state state;
        int listen_fd = -1;
        unlink(socket_path);
        if (prepare_listener(&state, &listen_fd, 1)) {
            int result = rm_ask_agent(socket_path, owner, account, "someoneelse");
            int queued = connection_is_queued(listen_fd);
            close(listen_fd);
            check("W7 an account mismatch is refused before the request is sent",
                  result == 0 && !queued,
                  queued ? "the request was sent anyway" : "insufficient reason");
        } else {
            check("W7 an account mismatch is refused before the request is sent", 0, "stub socket could not start");
        }
    }

    {
        stub_state state;
        int listen_fd = -1;
        unlink(socket_path);
        chmod(support, 0777);
        if (prepare_listener(&state, &listen_fd, 1)) {
            int result = rm_ask_agent(socket_path, owner, account, account);
            int queued = connection_is_queued(listen_fd);
            close(listen_fd);
            check("W8 a world-writable socket directory is refused",
                  result == 0 && !queued,
                  queued ? "the module connected to a socket anyone could replace" : "insufficient reason");
        } else {
            check("W8 a world-writable socket directory is refused", 0, "stub socket could not start");
        }
        chmod(support, 0700);
    }

    snprintf(command, sizeof(command), "rm -rf '%s'", root);
    if (system(command) != 0) {
        printf("note: the temporary directory was left behind: %s\n", root);
    }

    printf("\n=== Summary: %d passed, %d failed ===\n", passes, failures);
    if (failures == 0) {
        printf("PAM WIRE CHECKS PASSED.\n");
        return 0;
    }
    return 1;
}

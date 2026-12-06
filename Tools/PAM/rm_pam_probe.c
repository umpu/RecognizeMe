/*
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * rm_pam_probe — sends one `pam.authenticate` envelope to RecognizeMe.app and prints the reply.
 *
 * Used by Tools/PAM/run_verify_pam_ipc_guard.sh to prove two things without a camera:
 *   - an ordinary (non-root, unsigned) process gets `denied`, never `allow`;
 *   - the wire format in pam_recognizeme.c is one the agent actually answers.
 *
 * Usage: rm_pam_probe <socket-path> <service> <user>
 */

#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: %s <socket-path> <service> <user>\n", argv[0]);
        return 2;
    }
    const char *socket_path = argv[1];
    const char *service = argv[2];
    const char *user = argv[3];

    struct sockaddr_un address;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    if (strlen(socket_path) >= sizeof(address.sun_path)) {
        fprintf(stderr, "socket path is too long\n");
        return 2;
    }
    strncpy(address.sun_path, socket_path, sizeof(address.sun_path) - 1);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return 2;
    }
    int no_sigpipe = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe, sizeof(no_sigpipe));
    struct timeval send_timeout = { 5, 0 };
    struct timeval recv_timeout = { 60, 0 };
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &send_timeout, sizeof(send_timeout));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &recv_timeout, sizeof(recv_timeout));

    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        perror("connect");
        close(fd);
        return 2;
    }

    char request[256];
    int request_length = snprintf(request, sizeof(request),
                                  "{\"command\":\"pam.authenticate\",\"extra\":{\"service\":\"%s\",\"user\":\"%s\"}}\n",
                                  service, user);
    if (request_length <= 0 || (size_t)request_length >= sizeof(request)) {
        fprintf(stderr, "request does not fit\n");
        close(fd);
        return 2;
    }
    if (write(fd, request, (size_t)request_length) != request_length) {
        perror("write");
        close(fd);
        return 2;
    }

    char reply[64];
    ssize_t received = read(fd, reply, sizeof(reply) - 1);
    close(fd);
    if (received <= 0) {
        fprintf(stderr, "no reply\n");
        return 2;
    }
    reply[received] = '\0';
    char *newline = strchr(reply, '\n');
    if (newline != NULL) {
        *newline = '\0';
    }
    printf("%s\n", reply);
    return 0;
}

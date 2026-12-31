/* http-serve-workers.cy — multi-OS-thread HTTP server core using ClassyC
 * fibers (`go`) and channels (`Chan<int>`).
 *
 * Model:
 *   acceptor (main OS thread) ──cfd──► Chan<int> ──► N worker fibers
 *                                                    (pinned to N OS threads)
 */
#include "httpserve.h"
#include "chan.h"
#include <stdio.h>

extern int  accept(int fd, void *addr, void *addrlen);
extern int  close(int fd);

static void http_worker_loop(Chan<int> *jobs) {
    int cfd = 0;
    while (jobs.Recv(&cfd)) {
        http_handle_client(cfd);
        close(cfd);
    }
}

int serve_workers(int port, int nworkers) {
    if (nworkers < 1) nworkers = 1;
    if (nworkers > 32) nworkers = 32;

    int sfd = http_listen(port);
    if (sfd < 0) return 1;

    cy_sched_init(nworkers);

    unowned Chan<int> *jobs = new Chan<int>(256);
    for (int i = 0; i < nworkers; i++)
        go http_worker_loop(jobs);

    printf("ClassyC http-serve-workers listening on http://127.0.0.1:%d (%d workers)\n",
           port, nworkers);
    fflush(stdout);

    for (;;) {
        int cfd = accept(sfd, 0, 0);
        if (cfd < 0) continue;
        jobs.Send(cfd);
    }
    return 0;
}

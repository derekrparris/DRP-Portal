// SPDX-License-Identifier: Apache-2.0
// Runs libtailscale's tstestcontrol (local Tailscale control server + DERP +
// STUN) in its own process and prints the control URL on stdout, then blocks
// until the process is terminated.
//
// It must be a separate process: the Go runtime of the test control server
// cannot share an address space with the Go runtime linked into drp-tailscale
// (duplicate runtime symbols, corrupted allocator state).
#include <stdio.h>
#include <unistd.h>
#include "libtestcontrol.h"

int main(void) {
    char url[512];
    if (RunControl(url, sizeof url) != 0) {
        fprintf(stderr, "RunControl failed\n");
        return 1;
    }
    printf("%s\n", url);
    fflush(stdout);
    // Keep the control server alive until the parent kills us.
    for (;;) {
        sleep(3600);
    }
}

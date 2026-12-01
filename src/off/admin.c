/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
/* Feature admin not built: "admin" and "admin_socket" are refused when read; titerctl says so. */
#include <stdio.h>
#include "admin.h"
#include "ctl.h"
#include "feature.h"

bool admin_open(const config *c, char *err, size_t errlen) { (void)c; (void)err; (void)errlen; return true; }
bool admin_start(char *err, size_t errlen) { (void)err; (void)errlen; return true; }
bool admin_no_login_warning(const config *c, char *out, size_t outlen) { (void)c; (void)out; (void)outlen; return false; }
void admin_stop(void) {}
size_t admin_fds(int fds[3]) { (void)fds; return 0; }
void admin_handover(void) {}
int ctl_main(int argc, char **argv)
{
    (void)argc; (void)argv;
    fprintf(stderr, "titerctl: %s\n", FEAT_MISSING("admin"));
    return 2;
}

/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
/* Feature firewall not built: the directives firewall, firewall_* and forwarding are refused when read, so a
 * configuration of this build asks for no system change and titer system apply has nothing to do (the service
 * scripts call it in every build); titer system undo and status find no journal of this build's own. */
#include <stdio.h>
#include <string.h>

#include "feature.h"
#include "syschange.h"

int sys_main(int argc, char **argv)
{
    const char *cmd = argc > 1 ? argv[1] : "";
    if (!strcmp(cmd, "apply") || !strcmp(cmd, "undo") || !strcmp(cmd, "status") || !strcmp(cmd, "show")) {
        if (!strcmp(cmd, "status") || !strcmp(cmd, "show"))
            printf("no system changes: %s\n", FEAT_MISSING("firewall"));
        return 0;
    }
    fprintf(stderr, "titer system %s: %s\n", cmd, FEAT_MISSING("firewall"));
    return 2;
}

int sys_ctl(int argc, char **argv)
{
    if (argc >= 1 && (!strcmp(argv[0], "undo") || !strcmp(argv[0], "changes"))) {
        printf("no system changes: %s\n", FEAT_MISSING("firewall"));
        return 0;
    }
    return -1;
}

bool sys_config_check(const config *c, const char *origin, char *err, size_t errlen)
{
    (void)c; (void)origin; (void)err; (void)errlen;
    return true;
}

void sys_start_check(const config *c) { (void)c; }

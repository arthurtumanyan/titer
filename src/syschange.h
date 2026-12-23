/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * System changes and their journal (feature firewall; titer(8) "SYSTEM CHANGES"). Everything titer changes on the
 * machine outside its own files goes through this module and is recorded, before it is made, in the journal
 * TITER_CHANGES_FILE (/var/lib/titer-system/changes.json, root's, mode 0644, written atomically):
 *   - the nftables table inet titer, the only table titer writes (titer owns all of it, never another table);
 *   - the policy routing rules (fwmark lookup TABLE) and the local default routes of that table, for TPROXY;
 *   - the sysctl keys of forwarding, with the value they had before.
 * The daemon itself changes nothing: titer system apply (as root, before the service starts: ExecStartPre=+, the
 * OpenRC and procd scripts) makes the configuration's changes and takes back those it no longer wants; titer
 * system undo takes back all of them (titerctl undo and the removal of the package), or with --stop (the service's
 * stop) the redirects and the policy routing only: forwarding stays, so that the clients keep their route. Each
 * undo is idempotent; an entry that cannot be undone stays in the journal. Runtime
 * entries (nftables, routing, sysctl) carry the boot and the network namespace they were made in: after a
 * reboot they are gone with the state they describe and are dropped without an undo.
 */
#ifndef TITER_SYSCHANGE_H
#define TITER_SYSCHANGE_H

#include <stdbool.h>
#include <stddef.h>

#include "config.h"

/* The journal lies in a directory of root's alone (mode 0711), with the plans root accepted: never in the service's
 * state directory (/var/lib/titer, the StateDirectory of the unit; /var/db/titer), which the service's user may
 * write and so could take root's journal away, or swap it, between two commands. */
#ifndef TITER_CHANGES_FILE
#if defined(__FreeBSD__) || defined(__OpenBSD__)
#define TITER_CHANGES_FILE "/var/db/titer-system/changes.json"          /* hier(7): /var/db */
#else
#define TITER_CHANGES_FILE "/var/lib/titer-system/changes.json"
#define TITER_CHANGES_LEGACY "/var/lib/titer/changes.json"   /* revision 56 and earlier: moved on the first use */
#define TITER_CHANGES_MOVED "/var/lib/titer-system/.journal-moved" /* the move above done (or nothing to move) */
#endif
#endif
/* the pf anchor titer system apply loads (OpenBSD, FreeBSD): titer; a test build (make PF_ANCHOR_TEST=titer-test)
 * another, so that a host whose own anchor titer is live can run the tests */
#ifdef TITER_PF_ANCHOR
#define PF_ANCHOR TITER_PF_ANCHOR
#else
#define PF_ANCHOR "titer"
#endif
#define SYS_MAX_CHANGES 64          /* entries of the journal */
#define SYS_JOURNAL_MAX (64u << 10) /* bytes of the journal file */

/* titer system COMMAND ... (argv[0] is "system"); the exit status */
int sys_main(int argc, char **argv);

/* titerctl undo and titerctl changes, served without the control socket: the exit status, or -1 for any other
 * command */
int sys_ctl(int argc, char **argv);

/* The firewall directives of c are consistent with its listeners (called by config_load, so titer -t finds
 * their mistakes); false with the reason in err. */
bool sys_config_check(const config *c, const char *origin, char *err, size_t errlen);

/* whether firewall_bypass names protocol proto (IPPROTO_*) and, for TCP and UDP, port; whether it names the
 * protocol at all */
bool sys_bypassed(const config *c, uint8_t proto, uint16_t port);
bool sys_bypassed_any(const config *c, uint8_t proto);

/* At the start of the daemon: a warning when c asks for a firewall that titer system apply has not loaded in this
 * boot (a titer started by hand or by a service script without it). */
void sys_start_check(const config *c);

#endif

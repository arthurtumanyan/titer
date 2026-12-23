/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Landlock (titer.conf(5) landlock): after the user switch and before any thread starts, titer
 * restricts its own file system access to the directories it needs while it runs: those of
 * titer.conf, the rule files and lists, proxy_users, proxy_user_features, admin_users and
 * client_key for reading (a reload reads them again), those of the access log and the pid file for writing, that of the admin socket for
 * its removal at the stop, /etc and the system libraries for name resolution, and titer's own
 * directory for a binary upgrade. Rules name directories, not files, so that a file replaced by a
 * rename (editors, logrotate) is still reachable. The network is not restricted: upstreams and
 * client addresses are any port. With Landlock ABI 6 titer also may no longer signal processes or
 * connect to abstract unix sockets outside its own domain. Raw system calls, no library; the
 * kernel's ABI version decides which rights are handled. A kernel without Landlock runs without
 * it (warning). A binary upgrade inherits the rules; the new titer adds its own for its titer.conf,
 * which can only narrow them, up to the kernel's limit of 16 nested rule sets.
 */
#ifndef TITER_LANDLOCK_H
#define TITER_LANDLOCK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "config.h"

/* the rights of Landlock ABI 1-5 (the kernel's values; kept here so that old headers build) */
#define LL_EXECUTE     (1ull << 0)
#define LL_WRITE_FILE  (1ull << 1)
#define LL_READ_FILE   (1ull << 2)
#define LL_READ_DIR    (1ull << 3)
#define LL_REMOVE_FILE (1ull << 5)
#define LL_MAKE_DIR    (1ull << 7)
#define LL_MAKE_REG    (1ull << 8)
#define LL_MAKE_SOCK   (1ull << 9)
#define LL_TRUNCATE    (1ull << 14)

typedef struct {
    char     path[CFG_PATH_MAX];
    uint64_t access;                /* LL_* */
} ll_rule;

/* The directories for c (titer.conf at conf_path, titer at exe, "" = no upgrade) and the access
 * to each in out; the count, at most max. A path too long for a rule is left out. */
size_t landlock_rules(const config *c, const char *conf_path, const char *exe, ll_rule *out, size_t max);

/* Rules of the same path made one, their access joined, in the order of their first rule; the count left.
 * Landlock adds up the rules of a path, unveil(2) replaces a path's permissions with the last call's: so
 * titer.conf's directory, also the access log's, pid file's and admin socket's, kept only "c" and a reload
 * could not read titer.conf. */
size_t landlock_merge(ll_rule *r, size_t n);

/* After landlock_merge: each rule takes the access of every rule of a directory above it as well. Landlock grants a
 * path the rights of all the rules above it; unveil(2) only those of the closest unveiled path, so that a directory
 * unveiled for reading beneath one unveiled for writing (a list directory beneath titer.conf's) would lose the
 * writing. */
void landlock_inherit(ll_rule *r, size_t n);

/* The files name resolution reads in /etc (NULL-terminated). One that is a link out of /etc
 * (Ubuntu: /etc/resolv.conf -> /run/systemd/resolve/stub-resolv.conf) gets the directory it
 * links to, read only. Replaced by the unit test. */
extern const char *const *landlock_name_files;

/* The rights handled with Landlock ABI version abi (0: none), and the scopes (signals, abstract
 * unix sockets; ABI 6). */
uint64_t landlock_handled(int abi);
uint64_t landlock_scoped(int abi);

/* A file titer may not read under its rules: err (a failed reload) gets a note that says why; not when the
 * permissions of the file or a directory on its way refuse it (then the EACCES is theirs). */
void landlock_explain(char *err, size_t errlen);

/* The lists directory of titer's state directory, where fetched host lists are kept one directory per category
 * (titer.conf(5) list): TITER_LISTS_DIR (/var/lib/titer/lists; /var/titer/lists on OpenBSD) and, under systemd,
 * the first directory of STATE_DIRECTORY with /lists. Those that are directories now are put into out (at most 2,
 * no duplicate, resolved), their count returned. Landlock and unveil give read access beneath each at the start,
 * so that a list line added later that names a directory made there since the start is read by a reload. */
#ifndef TITER_LISTS_DIR
#ifdef __OpenBSD__
#define TITER_LISTS_DIR "/var/titer/lists"
#elif defined(__FreeBSD__)
#define TITER_LISTS_DIR "/var/db/titer/lists"        /* hier(7): a program's state in /var/db */
#else
#define TITER_LISTS_DIR "/var/lib/titer/lists"
#endif
#endif
size_t landlock_lists_dirs(char out[2][CFG_PATH_MAX]);

/* Restricts titer when on; inherited: titer started from a binary upgrade. */
bool landlock_apply(bool on, const config *c, const char *conf_path, bool inherited, char *err, size_t errlen);

#endif

/*
** Shared helpers for the SQLite3MultipleCiphers fuzz harnesses.
**
** State kept across inputs, on purpose:
**  - a private scratch directory (created once under $TMPDIR, the process cwd
**    is moved there while an input runs and restored by fuzz_reset()). fuzz_reset() deletes every file in it after each input,
**    so database files, journals and attached files never leak into the next
**    input.
**  - nothing else: fuzz_reset() calls sqlite3_shutdown(), which frees the
**    multiple-ciphers global parameter tables (sqlite3mcTermCipherTables), and
**    the next sqlite3_initialize() rebuilds them from the compiled-in
**    defaults. So a "default:" change made by one input (PRAGMA/URI/
**    sqlite3mc_config) cannot change the result of the next one.
**
** Sandbox: every file SQLite creates, writes or removes goes through the unix
** VFS system-call table (shared by every unix VFS variant and the
** multipleciphers VFS stacked on them). fuzz_setup_dir() overrides its "open",
** "unlink", "mkdir" and "rmdir" entries with SQLite's own
** xSetSystemCall() hook: an open for writing/creating, an unlink, mkdir or
** rmdir of any resolved path outside the scratch directory fails with EACCES
** (SQLite then reports SQLITE_CANTOPEN or falls back to read-only). This covers
** ATTACH (literal, computed or percent-encoded URI file names), VACUUM INTO,
** journals and temp files, whatever VFS the URI selects. Temp files go to the
** scratch directory (SQLITE_TMPDIR), and fuzz_reset() clears
** sqlite3_temp_directory (set by PRAGMA temp_store_directory, not reset by
** sqlite3_shutdown()). The zipfile virtual table writes with stdio, not the
** VFS, so the authorizer denies creating one.
*/
#ifndef MC_FUZZ_COMMON_H
#define MC_FUZZ_COMMON_H

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sqlite3mc.h"

static char g_fuzz_dir[PATH_MAX];
static int g_fuzz_home = -1; /* fd of the original cwd, restored between inputs */

/* Is this (SQLite-resolved, absolute; or cwd-relative) path a direct entry
** of the scratch directory, or the directory itself? */
static int fuzz_path_ok(const char* p)
{
  size_t n = strlen(g_fuzz_dir);
  const char* rest = p;
  if (p[0] == '/')
  {
    if (strncmp(p, g_fuzz_dir, n) != 0) return 0;
    if (p[n] == 0) return 1;
    if (p[n] != '/') return 0;
    rest = p + n + 1;
  }
  return strchr(rest, '/') == NULL && strcmp(rest, "..") != 0;
}

typedef int (*fuzz_open_fn)(const char*, int, int);
typedef int (*fuzz_path_fn)(const char*);
typedef int (*fuzz_mkdir_fn)(const char*, mode_t);
static fuzz_open_fn g_real_open;
static fuzz_path_fn g_real_unlink;
static fuzz_mkdir_fn g_real_mkdir;
static fuzz_path_fn g_real_rmdir;

static int fuzz_sys_open(const char* path, int flags, int mode)
{
  if ((flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)) && !fuzz_path_ok(path)) { errno = EACCES; return -1; }
  return g_real_open(path, flags, mode);
}
static int fuzz_sys_unlink(const char* path)
{
  if (!fuzz_path_ok(path)) { errno = EACCES; return -1; }
  return g_real_unlink(path);
}
static int fuzz_sys_mkdir(const char* path, mode_t mode)
{
  if (!fuzz_path_ok(path)) { errno = EACCES; return -1; }
  return g_real_mkdir(path, mode);
}
static int fuzz_sys_rmdir(const char* path)
{
  if (!fuzz_path_ok(path)) { errno = EACCES; return -1; }
  return g_real_rmdir(path);
}

static void fuzz_setup_dir(void)
{
  const char* tmp;
  char made[PATH_MAX];
  sqlite3_vfs* unix_vfs;
  if (g_fuzz_dir[0]) return;
  g_fuzz_home = open(".", O_RDONLY | O_DIRECTORY);
  tmp = getenv("TMPDIR");
  if (!tmp || !*tmp) tmp = "/tmp";
  snprintf(made, sizeof(made), "%s/mcfuzz-XXXXXX", tmp);
  /* realpath: SQLite resolves symlinks in the names it opens */
  if (mkdtemp(made) == NULL || realpath(made, g_fuzz_dir) == NULL || chdir(g_fuzz_dir) != 0 ||
      setenv("SQLITE_TMPDIR", g_fuzz_dir, 1) != 0)
  {
    perror("mcfuzz: scratch dir");
    abort();
  }
  /* The system-call overrides live in a static table that survives
  ** sqlite3_shutdown(), so they are installed once. */
  sqlite3_initialize();
  unix_vfs = sqlite3_vfs_find("unix");
  if (!unix_vfs || !unix_vfs->xSetSystemCall)
  {
    fprintf(stderr, "mcfuzz: no unix VFS\n");
    abort();
  }
  g_real_open = (fuzz_open_fn) unix_vfs->xGetSystemCall(unix_vfs, "open");
  g_real_unlink = (fuzz_path_fn) unix_vfs->xGetSystemCall(unix_vfs, "unlink");
  g_real_mkdir = (fuzz_mkdir_fn) unix_vfs->xGetSystemCall(unix_vfs, "mkdir");
  g_real_rmdir = (fuzz_path_fn) unix_vfs->xGetSystemCall(unix_vfs, "rmdir");
  if (!g_real_open || !g_real_unlink || !g_real_mkdir || !g_real_rmdir ||
      unix_vfs->xSetSystemCall(unix_vfs, "open", (sqlite3_syscall_ptr) fuzz_sys_open) != SQLITE_OK ||
      unix_vfs->xSetSystemCall(unix_vfs, "unlink", (sqlite3_syscall_ptr) fuzz_sys_unlink) != SQLITE_OK ||
      unix_vfs->xSetSystemCall(unix_vfs, "mkdir", (sqlite3_syscall_ptr) fuzz_sys_mkdir) != SQLITE_OK ||
      unix_vfs->xSetSystemCall(unix_vfs, "rmdir", (sqlite3_syscall_ptr) fuzz_sys_rmdir) != SQLITE_OK)
  {
    fprintf(stderr, "mcfuzz: cannot install the scratch-dir sandbox\n");
    abort();
  }
}

/* Remove every file the input created in the scratch directory */
static void fuzz_clean_dir(void)
{
  DIR* d = opendir(g_fuzz_dir);
  struct dirent* e;
  char path[1024];
  if (!d) return;
  while ((e = readdir(d)) != NULL)
  {
    if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
    snprintf(path, sizeof(path), "%s/%s", g_fuzz_dir, e->d_name);
    if (unlink(path) != 0) rmdir(path); /* a dot-file lock is a directory */
  }
  closedir(d);
}

static void fuzz_reset(void)
{
  /* Process-global, set by PRAGMA temp_store_directory; sqlite3_shutdown()
  ** keeps it. Freed while the allocator is still up. */
  sqlite3_free(sqlite3_temp_directory);
  sqlite3_temp_directory = 0;
  sqlite3_shutdown();
  fuzz_clean_dir();
  /* Back to the original cwd: the engine opens the next input (a relative
  ** path when run over a directory of files) from there. */
  if (g_fuzz_home >= 0 && fchdir(g_fuzz_home) != 0) abort();
}

/* Cap key derivation work so one input cannot spend minutes in PBKDF2/Argon2
** (the parameters accept up to 0x7fffffff). The caps keep every cipher's
** compiled-in default reachable, so the test/ databases still open. */
static void fuzz_cap_kdf(void)
{
  static const char* ciphers[] = { "aes256cbc", "chacha20", "sqlcipher", "ascon128", "aes256gcm", "aegis" };
  size_t i;
  for (i = 0; i < sizeof(ciphers) / sizeof(ciphers[0]); i++)
  {
    sqlite3mc_config_cipher(NULL, ciphers[i], "max:kdf_iter", 256000);
    sqlite3mc_config_cipher(NULL, ciphers[i], "max:fast_kdf_iter", 4096);
    sqlite3mc_config_cipher(NULL, ciphers[i], "max:tcost", 4);
    sqlite3mc_config_cipher(NULL, ciphers[i], "max:mcost", 65536);
    sqlite3mc_config_cipher(NULL, ciphers[i], "max:pcost", 4);
  }
}

static void fuzz_init(void)
{
  fuzz_setup_dir();
  if (chdir(g_fuzz_dir) != 0) abort(); /* relative names of this input live in the scratch dir */
  sqlite3_initialize();
  fuzz_cap_kdf();
}

static int fuzz_authorizer(void* p, int op, const char* a1, const char* a2, const char* a3, const char* a4)
{
  (void) p; (void) a3; (void) a4;
  if (op == SQLITE_CREATE_VTABLE && a2 != NULL &&
      sqlite3_stricmp(a2, "zipfile") == 0)
    return SQLITE_DENY;
  return SQLITE_OK;
}

/* Deterministic work bound (VM op count, not wall time) */
static int fuzz_progress(void* p)
{
  int* n = (int*) p;
  return ++*n > 200000;
}

static int g_progress_count;

static void fuzz_guard_db(sqlite3* db)
{
  g_progress_count = 0;
  sqlite3_set_authorizer(db, fuzz_authorizer, NULL);
  sqlite3_progress_handler(db, 100, fuzz_progress, &g_progress_count);
  sqlite3_limit(db, SQLITE_LIMIT_LENGTH, 1000000);
  sqlite3_limit(db, SQLITE_LIMIT_SQL_LENGTH, 100000);
  sqlite3_limit(db, SQLITE_LIMIT_ATTACHED, 3);
}

static char* fuzz_strndup(const uint8_t* data, size_t size)
{
  char* s = (char*) malloc(size + 1);
  if (!s) return NULL;
  memcpy(s, data, size);
  s[size] = 0;
  return s;
}

static int fuzz_write_file(const char* path, const uint8_t* data, size_t size)
{
  FILE* f = fopen(path, "wb");
  if (!f) return 0;
  if (size && fwrite(data, 1, size, f) != size) { fclose(f); return 0; }
  fclose(f);
  return 1;
}

/* Step through every row of a statement, reading every column */
static void fuzz_drain(sqlite3* db, const char* sql)
{
  sqlite3_stmt* st = NULL;
  if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) { sqlite3_finalize(st); return; }
  while (sqlite3_step(st) == SQLITE_ROW)
  {
    int i, n = sqlite3_column_count(st);
    for (i = 0; i < n; i++) { (void) sqlite3_column_blob(st, i); (void) sqlite3_column_bytes(st, i); }
  }
  sqlite3_finalize(st);
}

#endif

/*
** fuzz_backup: sqlite3_backup_init/step between two databases with
** different cipher configurations (sqlite3mcIsBackupSupported and the page
** copy through two codecs with different reserved bytes / page sizes).
** Byte 0 picks the source configuration, byte 1 the destination one (or a
** plain database), byte 2 the destination page size; the rest is SQL that
** fills the source database before the backup.
*/
#include "fuzz_common.h"

static const char* const kConfigs[] = {
  "",                                   /* plain, no encryption */
  "cipher=aes128cbc&key=k1",
  "cipher=aes256cbc&key=k1",
  "cipher=chacha20&key=k1&kdf_iter=2",
  "cipher=sqlcipher&legacy=4&key=k1&kdf_iter=2",
  "cipher=sqlcipher&legacy=3&key=k1&kdf_iter=2",
  "cipher=sqlcipher&legacy=1&key=k1&kdf_iter=2",
  "cipher=sqlcipher&key=k1&kdf_iter=2&hmac_algorithm=sha512",
  "cipher=rc4&key=k1",
  "cipher=ascon128&key=k1&kdf_iter=2",
  "cipher=aes256gcm&key=k1&kdf=pbkdf2&kdf_iter=2",
  "cipher=aegis&key=k1&tcost=1&mcost=8",
  "cipher=chacha20&key=k2&kdf_iter=2&plaintext_header_size=32",
  "cipher=sqlcipher&legacy=4&key=k2&kdf_iter=2&plaintext_header_size=32",
};
#define NCONF (sizeof(kConfigs) / sizeof(kConfigs[0]))

static sqlite3* open_cfg(const char* name, int idx)
{
  sqlite3* db = NULL;
  char uri[512];
  snprintf(uri, sizeof(uri), "file:%s?%s", name, kConfigs[idx]);
  if (sqlite3_open_v2(uri, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI, NULL) != SQLITE_OK)
  {
    sqlite3_close_v2(db);
    return NULL;
  }
  fuzz_guard_db(db);
  return db;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  sqlite3 *src = NULL, *dst = NULL;
  sqlite3_backup* bk;
  char* sql;
  char pragma[64];
  if (size < 3 || size > 20000) return -1;
  sql = fuzz_strndup(data + 3, size - 3);
  if (!sql) return 0;

  fuzz_init();
  src = open_cfg("src.db", data[0] % NCONF);
  dst = open_cfg("dst.db", data[1] % NCONF);
  if (src && dst)
  {
    sqlite3_exec(src, sql, NULL, NULL, NULL);
    g_progress_count = 0;
    snprintf(pragma, sizeof(pragma), "PRAGMA page_size=%d", 512 << (data[2] % 8));
    sqlite3_exec(dst, pragma, NULL, NULL, NULL);
    bk = sqlite3_backup_init(dst, "main", src, "main");
    if (bk)
    {
      sqlite3_backup_step(bk, -1);
      sqlite3_backup_finish(bk);
    }
    g_progress_count = 0;
    fuzz_drain(dst, "PRAGMA integrity_check");
    fuzz_drain(dst, "SELECT name FROM sqlite_schema");
  }
  sqlite3_close_v2(src);
  sqlite3_close_v2(dst);
  free(sql);
  fuzz_reset();
  return 0;
}

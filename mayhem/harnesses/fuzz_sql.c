/*
** fuzz_sql: SQL script (incl. cipher PRAGMAs key/rekey/cipher/legacy/...,
** sqlite3mc_config(), sqlite3mc_codec_data(), ATTACH ... KEY) run with
** sqlite3_exec() on a file-backed database, so every page goes through the
** multipleciphers VFS and the codec (cipher_config.c, codecext.c,
** rekeyvacuum.c, cipher_*.c).
*/
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  sqlite3* db = NULL;
  char* sql;
  if (size > 100000) return -1;
  sql = fuzz_strndup(data, size);
  if (!sql) return 0;

  fuzz_init();
  if (sqlite3_open_v2("fuzz.db", &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI, NULL) == SQLITE_OK)
  {
    fuzz_guard_db(db);
    sqlite3_exec(db, sql, NULL, NULL, NULL);
  }
  sqlite3_close_v2(db);
  free(sql);
  fuzz_reset();
  return 0;
}

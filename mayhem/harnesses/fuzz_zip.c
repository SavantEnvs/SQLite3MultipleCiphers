/*
** fuzz_zip: the bundled zipfile / sqlar / compress extensions on a fuzzed
** blob: the zipfile(?) table-valued function parses the ZIP end-of-central-
** directory, central directory and local headers and inflates entries with
** the bundled miniz; uncompress() and sqlar_uncompress() inflate raw data.
*/
#include "fuzz_common.h"

static void run(sqlite3* db, const char* sql, const uint8_t* data, size_t size)
{
  sqlite3_stmt* st = NULL;
  if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK)
  {
    sqlite3_bind_blob(st, 1, data, (int) size, SQLITE_STATIC);
    while (sqlite3_step(st) == SQLITE_ROW)
    {
      int i, n = sqlite3_column_count(st);
      for (i = 0; i < n; i++) (void) sqlite3_column_blob(st, i);
    }
  }
  sqlite3_finalize(st);
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  sqlite3* db = NULL;
  if (size > 200000) return -1;
  fuzz_init();
  if (sqlite3_open_v2(":memory:", &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK)
  {
    fuzz_guard_db(db);
    run(db, "SELECT name, mode, mtime, sz, rawdata, data, method FROM zipfile(?1)", data, size);
    run(db, "SELECT uncompress(?1)", data, size);
    run(db, "SELECT sqlar_uncompress(?1, 65536)", data, size);
  }
  sqlite3_close_v2(db);
  fuzz_reset();
  return 0;
}

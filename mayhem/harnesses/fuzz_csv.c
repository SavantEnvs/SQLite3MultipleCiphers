/*
** fuzz_csv: the bundled csv and vsv virtual tables reading fuzzed delimited
** text. Byte 0 and 1 pick the options (header, separators, affinity, nulls,
** validatetext); the rest is the file. vsv reads it from a file, csv from
** its data= argument.
*/
#include "fuzz_common.h"

static const char* const kFsep[] = { ",", ";", "\\t", "|" };
static const char* const kRsep[] = { "\\n", "\\r", ";", "\\x1e" };
static const char* const kAff[] = { "none", "blob", "text", "integer", "real", "numeric" };

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  sqlite3* db = NULL;
  char* sql;
  char* text;
  uint8_t a, b;
  if (size < 2 || size > 100000) return -1;
  a = data[0]; b = data[1];
  fuzz_init();
  if (fuzz_write_file("in.csv", data + 2, size - 2) &&
      sqlite3_open_v2(":memory:", &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK)
  {
    fuzz_guard_db(db);
    sql = sqlite3_mprintf(
        "CREATE VIRTUAL TABLE temp.v USING vsv(filename='in.csv', header=%s, fsep='%s', rsep='%s', "
        "affinity=%s, nulls=%s, validatetext=%s%s)",
        (a & 1) ? "yes" : "no", kFsep[(a >> 1) % 4], kRsep[(a >> 3) % 4], kAff[(a >> 5) % 6],
        (b & 1) ? "on" : "off", (b & 2) ? "on" : "off", (b & 4) ? ", columns=3" : "");
    if (sql && sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK)
      fuzz_drain(db, "SELECT * FROM temp.v");
    sqlite3_free(sql);

    text = fuzz_strndup(data + 2, size - 2);
    if (text)
    {
      sql = sqlite3_mprintf("CREATE VIRTUAL TABLE temp.c USING csv(data=%Q, header=%s%s)", text,
                            (b & 8) ? "yes" : "no", (b & 16) ? ", columns=4" : "");
      g_progress_count = 0;
      if (sql && sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK)
        fuzz_drain(db, "SELECT * FROM temp.c");
      sqlite3_free(sql);
      free(text);
    }
  }
  sqlite3_close_v2(db);
  fuzz_reset();
  return 0;
}

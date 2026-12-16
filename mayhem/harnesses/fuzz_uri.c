/*
** fuzz_uri: the query string of a database URI (cipher=, key=, hexkey=,
** legacy=, kdf_iter=, plaintext_header_size=, cipher_salt=, ...), which
** sqlite3mc parses when the database is opened (cipher_config.c URI handling,
** key/salt decoding, per-cipher parameter validation). The database is
** created, written, closed, and opened again with the same URI.
*/
#include "fuzz_common.h"

static void run_once(const char* uri, int create)
{
  sqlite3* db = NULL;
  if (sqlite3_open_v2(uri, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI, NULL) == SQLITE_OK)
  {
    fuzz_guard_db(db);
    if (create)
      sqlite3_exec(db, "CREATE TABLE IF NOT EXISTS t(a INTEGER PRIMARY KEY, b TEXT);"
                       "INSERT INTO t(b) VALUES('alpha'),(printf('%.300c', 'z'));", NULL, NULL, NULL);
    fuzz_drain(db, "SELECT * FROM t");
  }
  sqlite3_close_v2(db);
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  char* uri;
  size_t i, n = 0;
  if (size > 4096) return -1;
  uri = (char*) malloc(size + 16);
  if (!uri) return 0;
  memcpy(uri, "file:fuzz.db?", 13);
  n = 13;
  /* A URI is a C string: a NUL ends it, so it cannot be part of one */
  for (i = 0; i < size; i++)
    if (data[i] != 0) uri[n++] = (char) data[i];
  uri[n] = 0;
  fuzz_init();
  run_once(uri, 1);
  run_once(uri, 0);
  free(uri);
  fuzz_reset();
  return 0;
}

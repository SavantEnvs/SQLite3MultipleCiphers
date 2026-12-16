/*
** fuzz_vle: the Value Level Encryption SQL functions (sqlite3mc_vle.c).
** sqlite3mc_vle_key(passphrase, salt, algorithm, options) parses a key spec
** and an option string; sqlite3mc_vle_decrypt(blob[, scope]) decodes a VLE
** envelope from fuzzed bytes; encrypt/decrypt round-trips a fuzzed value and
** must give the value back.
**
** Input: byte 0 = flags, byte 1 = length of the passphrase, byte 2 = length
** of the option string, byte 3 = length of the scope; then passphrase,
** options, scope, and the rest is the value / envelope.
*/
#include "fuzz_common.h"

static const char* const kAlgos[] = { "chacha20", "ascon128", "bogus" };

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  sqlite3* db = NULL;
  sqlite3_stmt* st = NULL;
  size_t lp, lo, ls, off;
  const uint8_t *pass, *opt, *scope, *rest;
  size_t nrest;
  char* options = NULL;
  uint8_t flags;
  if (size < 4 || size > 100000) return -1;
  flags = data[0];
  lp = data[1] % 64; lo = data[2] % 64; ls = data[3] % 64;
  off = 4;
  if (size < off + lp + lo + ls) return -1;
  pass = data + off; off += lp;
  opt = data + off; off += lo;
  scope = data + off; off += ls;
  rest = data + off; nrest = size - off;

  /* The option string is fuzzed; kdf_iter is appended last (the parser keeps
  ** the last value) so an input cannot ask for 2^31 PBKDF2 iterations */
  options = (char*) malloc(lo + 16);
  if (!options) return 0;
  memcpy(options, opt, lo);
  memcpy(options + lo, lo ? ",kdf_iter=2" : "kdf_iter=2", lo ? 12 : 11);

  fuzz_init();
  if (sqlite3_open_v2(":memory:", &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK)
  {
    fuzz_guard_db(db);
    if (sqlite3_prepare_v2(db, "SELECT sqlite3mc_vle_key(?1, ?2, ?3, ?4)", -1, &st, NULL) == SQLITE_OK)
    {
      sqlite3_bind_blob(st, 1, pass, (int) lp, SQLITE_STATIC);
      if (flags & 1) sqlite3_bind_null(st, 2);
      else sqlite3_bind_blob(st, 2, scope, (int) ls, SQLITE_STATIC);
      sqlite3_bind_text(st, 3, kAlgos[(flags >> 1) % 3], -1, SQLITE_STATIC);
      sqlite3_bind_text(st, 4, options, -1, SQLITE_STATIC);
      sqlite3_step(st);
    }
    sqlite3_finalize(st); st = NULL;

    /* Decode the fuzzed bytes as an encrypted value */
    if (sqlite3_prepare_v2(db, (flags & 8) ? "SELECT sqlite3mc_vle_decrypt(?1, ?2), sqlite3mc_vle_version(?1)"
                                           : "SELECT sqlite3mc_vle_decrypt(?1), sqlite3mc_vle_version(?1)",
                           -1, &st, NULL) == SQLITE_OK)
    {
      sqlite3_bind_blob(st, 1, rest, (int) nrest, SQLITE_STATIC);
      if (flags & 8) sqlite3_bind_blob(st, 2, scope, (int) ls, SQLITE_STATIC);
      if (sqlite3_step(st) == SQLITE_ROW) (void) sqlite3_column_blob(st, 0);
    }
    sqlite3_finalize(st); st = NULL;

    /* Round trip: decrypt(encrypt(x, scope), scope) == x */
    if (sqlite3_prepare_v2(db, "SELECT sqlite3mc_vle_decrypt(sqlite3mc_vle_encrypt(?1, ?2), ?2)", -1, &st, NULL) == SQLITE_OK)
    {
      sqlite3_bind_blob(st, 1, rest, (int) nrest, SQLITE_STATIC);
      sqlite3_bind_blob(st, 2, scope, (int) ls, SQLITE_STATIC);
      if (sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) == SQLITE_BLOB)
      {
        const void* out = sqlite3_column_blob(st, 0);
        int n = sqlite3_column_bytes(st, 0);
        if (n != (int) nrest || (n > 0 && memcmp(out, rest, (size_t) n) != 0))
        {
          fprintf(stderr, "VLE round trip changed the value (%d -> %d bytes)\n", (int) nrest, n);
          abort();
        }
      }
    }
    sqlite3_finalize(st);
  }
  sqlite3_close_v2(db);
  free(options);
  fuzz_reset();
  return 0;
}

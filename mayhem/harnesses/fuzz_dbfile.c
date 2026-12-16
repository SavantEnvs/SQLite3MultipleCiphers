/*
** fuzz_dbfile: an encrypted database file. Byte 0 picks the cipher
** configuration (the configurations of the encrypted databases in test/,
** key 'testkey', plus ciphers without page authentication so that mutated
** pages are decrypted and parsed). The rest of the input is the file, opened
** through the multipleciphers VFS: header/salt detection, page decryption,
** HMAC/tag checks and KDFs (sqlite3mc_vfs.c, cipher_*.c), then the b-tree
** layer reads the decrypted pages.
*/
#include "fuzz_common.h"

static const char* const kConfigs[] = {
  "cipher=sqlcipher&legacy=1",
  "cipher=sqlcipher&legacy=2&fast_kdf_iter=4000&hmac_salt_mask=0",
  "cipher=sqlcipher&legacy=2&hmac_pgno=2",
  "cipher=sqlcipher&legacy=2",
  "cipher=sqlcipher&legacy=3",
  "cipher=sqlcipher&legacy=4",
  "cipher=aegis",
  "cipher=ascon128",
  "cipher=aes256gcm",
  "cipher=chacha20",
  "cipher=aes128cbc",
  "cipher=aes256cbc",
  "cipher=rc4",
  "cipher=sqlcipher&legacy=4&hmac_check=0",
  "cipher=sqlcipher&legacy=1&hmac_check=0",
  "cipher=aes256gcm&hmac_check=0",
};

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  sqlite3* db = NULL;
  char uri[512];
  if (size < 1) return -1;
  fuzz_init();
  snprintf(uri, sizeof(uri), "file:fuzz.db?%s&key=testkey",
           kConfigs[data[0] % (sizeof(kConfigs) / sizeof(kConfigs[0]))]);
  if (fuzz_write_file("fuzz.db", data + 1, size - 1) &&
      sqlite3_open_v2(uri, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_URI, NULL) == SQLITE_OK)
  {
    fuzz_guard_db(db);
    fuzz_drain(db, "SELECT type, name, tbl_name, sql FROM sqlite_schema");
    fuzz_drain(db, "PRAGMA integrity_check");
    fuzz_drain(db, "SELECT * FROM t1 LIMIT 200");
    fuzz_drain(db, "SELECT * FROM persons LIMIT 200");
  }
  sqlite3_close_v2(db);
  fuzz_reset();
  return 0;
}

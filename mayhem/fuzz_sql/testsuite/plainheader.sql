pragma cipher='chacha20'; pragma plaintext_header_size=32; pragma kdf_iter=2; pragma key='k';
create table t(x); insert into t values(1); select sqlite3mc_config('default:cipher', 'aes256cbc'); select * from t;

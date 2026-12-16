pragma cipher='aes256gcm'; pragma kdf='pbkdf2'; pragma kdf_iter=2; pragma key='abc';
create table t(a,b); insert into t values(1,'x'),(2,zeroblob(2000));
pragma rekey='newkey'; select * from t; select sqlite3mc_codec_data('cipher_salt'); select sqlite3mc_config('cipher');
attach 'b.db' as b key 'k2'; create table b.u as select * from t; pragma b.rekey=''; select count(*) from b.u;

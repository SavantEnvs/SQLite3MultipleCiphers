pragma cipher='sqlcipher'; pragma legacy=3; pragma hexkey='00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff';
create table t(x); insert into t values(zeroblob(5000)); pragma hexrekey='aabb'; select length(x) from t;

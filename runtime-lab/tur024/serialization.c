/* Inert fixed record codec. No production paths, credentials, or Bluetooth operations. */
#define main tur023_model_main
#include "../tur023/state_model.c"
#undef main
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#else
#include <openssl/sha.h>
#endif
#define BODY 20u
#define WIRE 52u
static int digest(const unsigned char *p,unsigned char *out){
#ifdef _WIN32
 BCRYPT_ALG_HANDLE alg=NULL;
 if(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,NULL,0)!=0)return 0;
 NTSTATUS st=BCryptHash(alg,NULL,0,(PUCHAR)p,BODY,out,32);
 NTSTATUS close=BCryptCloseAlgorithmProvider(alg,0);
 return st==0&&close==0;
#else
 return SHA256(p,BODY,out)!=NULL;
#endif
}
static void put32(unsigned char *p,uint32_t n){for(unsigned i=0;i<4;i++)p[i]=(unsigned char)(n>>(8u*i));}
static uint32_t get32(const unsigned char *p){uint32_t n=0;for(unsigned i=0;i<4;i++)n|=(uint32_t)p[i]<<(8u*i);return n;}
static int encode(Record r,unsigned char *b){
 if(!valid(r))return 0;
 memset(b,0,WIRE);memcpy(b,"X5J1",4);b[4]=1;b[5]=r.state==INTENT?3:4;
 put32(b+8,r.tx);put32(b+12,r.owner);put32(b+16,r.seq);return digest(b,b+BODY);
}
static Decision decode(const unsigned char *b,size_t n,Record *out){
 unsigned char hash[32];Record r={UNKNOWN,0,0,0};*out=r;
 if(n!=WIRE||!b||memcmp(b,"X5J1",4)||b[4]!=1||b[6]||b[7]||(b[5]!=3&&b[5]!=4))return HOLD_INVALID;
 if(!digest(b,hash)||memcmp(hash,b+BODY,32))return HOLD_INVALID;
 r.state=b[5]==3?INTENT:OBSERVED;r.tx=get32(b+8);r.owner=get32(b+12);r.seq=get32(b+16);
 if(!valid(r))return HOLD_INVALID;
 *out=r;return classify(r);
}
static FILE *open_fixture(const char *mode){
#ifdef _WIN32
 FILE *f=NULL;return fopen_s(&f,"fixture.bin",mode)==0?f:NULL;
#else
 return fopen("fixture.bin",mode);
#endif
}
static int save_fixture(const unsigned char *b){
 FILE *f=open_fixture("wbx");if(!f)return 0;
 int ok=fwrite(b,1,WIRE,f)==WIRE&&fflush(f)==0;
 return fclose(f)==0&&ok;
}
static int read_fixture(unsigned char *b){
 FILE *f=open_fixture("rb");if(!f)return 0;
 size_t n=fread(b,1,WIRE+1u,f);int ok=n==WIRE&&feof(f)&&!ferror(f);
 return fclose(f)==0&&ok;
}
int main(int argc,char **argv){
 Record intent={INTENT,7,3,1},observed={OBSERVED,7,3,2},out,other;
 unsigned char b[WIRE+1u],c[WIRE+1u],d[WIRE+1u];
 if(argc==2&&!strcmp(argv[1],"inspect")){
  if(!read_fixture(b)||decode(b,WIRE,&out)!=HOLD_PENDING||out.tx!=7||out.owner!=3||out.seq!=1||production_authorized(classify(out)))return 1;
  puts("TUR024_FRESH_PROCESS_READ_PASS; PRODUCTION_AUTHORIZATION=BLOCKED");return 0;
 }
 if(argc!=1)return 2;
 if(!encode(intent,b)||!encode(observed,d))return 1;
 if(!check(decode(b,WIRE,&out)==HOLD_PENDING&&out.tx==7&&out.owner==3&&out.seq==1,"CANONICAL_INTENT_ROUNDTRIP"))return 1;
 if(!check(decode(d,WIRE,&other)==HOLD_OBSERVED&&observe(out,other,1)==HOLD_OBSERVED&&!production_authorized(HOLD_OBSERVED),"OBSERVED_TRANSITION_NO_AUTHORITY"))return 1;
 int ok=1;for(size_t i=0;i<WIRE;i++)ok=ok&&decode(b,i,&out)==HOLD_INVALID;
 if(!check(ok,"ALL_TRUNCATIONS_REJECTED"))return 1;
 b[WIRE]=0;if(!check(decode(b,WIRE+1u,&out)==HOLD_INVALID,"TRAILING_BYTE_REJECTED"))return 1;
 ok=1;for(size_t i=0;i<WIRE;i++){memcpy(c,b,WIRE);c[i]^=1u;ok=ok&&decode(c,WIRE,&out)==HOLD_INVALID;}
 if(!check(ok,"SINGLE_BIT_CORRUPTION_REJECTED"))return 1;
 ok=1;const unsigned offsets[]={0,4,5,6,7,8,12,16};
 for(size_t i=0;i<sizeof offsets/sizeof offsets[0];i++){memcpy(c,b,WIRE);c[offsets[i]]=0;if(offsets[i]==6||offsets[i]==7)c[offsets[i]]=1;ok=ok&&digest(c,c+BODY)&&decode(c,WIRE,&out)==HOLD_INVALID;}
 if(!check(ok,"REHASHED_INVALID_FIELDS_REJECTED"))return 1;
 Record forged={OBSERVED,7,4,2};if(!encode(forged,c)||decode(c,WIRE,&other)!=HOLD_OBSERVED||decode(b,WIRE,&out)!=HOLD_PENDING)return 1;
 if(!check(observe(out,other,1)==HOLD_CONFLICT&&!production_authorized(classify(other)),"VALID_HASH_NOT_OWNER_AUTHORITY"))return 1;
 if(!check(save_fixture(b)&&!save_fixture(d)&&read_fixture(c)&&!memcmp(b,c,WIRE),"EXCLUSIVE_FIXTURE_REOPEN_UNCHANGED"))return 1;
 if(!check(decode(c,WIRE,&out)==HOLD_PENDING&&!production_authorized(classify(out))&&cases==8,"PERSISTED_RECORD_REMAINS_PENDING"))return 1;
 puts("TUR024_RUNTIME_PASS=9/9; FIXTURE_ONLY; PRODUCTION_AUTHORIZATION=BLOCKED; BLUETOOTH=NOT_RUN");return 0;
}

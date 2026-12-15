/* TUR027: inert snapshot bridge. Fixed fixture, never production. */
#define wmain tur022_fixture_main
#include "../tur022/crash_journal.c"
#undef wmain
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
/* TUR025: fixed inert two-record chain; no production path or authorization. */
#define CHAIN (2u*WIRE)
static Decision chain(const unsigned char *b,size_t n){
 Record a,z; Decision d;
 if(!b||n==0)return HOLD_ABSENT;
 if(n!=WIRE&&n!=CHAIN)return HOLD_INVALID;
 d=decode(b,WIRE,&a);
 if(d!=HOLD_PENDING||a.seq!=1)return HOLD_INVALID;
 if(n==WIRE)return HOLD_PENDING;
 d=decode(b+WIRE,WIRE,&z);
 if(d!=HOLD_OBSERVED)return HOLD_INVALID;
 return observe(a,z,1); /* Synthetic labels only, not actual identity evidence. */
}
static FILE *fixture(const char *mode){
#ifdef _WIN32
 FILE *f=NULL;return fopen_s(&f,"chain.bin",mode)==0?f:NULL;
#else
 return fopen("chain.bin",mode);
#endif
}
static int save_chain(const unsigned char *b){
 FILE *f=fixture("wbx");if(!f)return 0;
 int ok=fwrite(b,1,CHAIN,f)==CHAIN&&fflush(f)==0;
 return fclose(f)==0&&ok;
}
static int read_chain(unsigned char *b){
 FILE *f=fixture("rb");if(!f)return 0;
 size_t n=fread(b,1,CHAIN+1u,f);int ok=n==CHAIN&&feof(f)&&!ferror(f);
 return fclose(f)==0&&ok;
}
int tur025_fixture_main(int argc,char **argv){
 unsigned char b[CHAIN+1u],c[CHAIN+1u],saved[CHAIN+1u];
 Record intent={INTENT,7,3,1},observed={OBSERVED,7,3,2},bad=observed;
 if(!encode(intent,b)||!encode(observed,b+WIRE))return 1;
 if(argc==2&&!strcmp(argv[1],"inspect")){
  if(!read_chain(c)||memcmp(b,c,CHAIN)||chain(c,CHAIN)!=HOLD_OBSERVED||production_authorized(chain(c,CHAIN)))return 1;
  puts("TUR025_FRESH_READ_PASS; PRODUCTION_AUTHORIZATION=BLOCKED");return 0;
 }
 if(argc!=1)return 2;
 if(!check(chain(b,0)==HOLD_ABSENT&&chain(b,WIRE)==HOLD_PENDING&&!production_authorized(HOLD_PENDING),"ABSENCE_OR_INTENT_HOLD"))return 1;
 if(!check(chain(b,CHAIN)==HOLD_OBSERVED&&!production_authorized(HOLD_OBSERVED),"TWO_RECORD_CHAIN_HOLD"))return 1;
 int ok=1;for(size_t i=1;i<CHAIN;i++)if(i!=WIRE)ok=ok&&chain(b,i)==HOLD_INVALID;
 b[CHAIN]=0;if(!check(ok&&chain(b,CHAIN+1u)==HOLD_INVALID,"PARTIAL_OR_EXTRA_CHAIN_REJECTED"))return 1;
 memcpy(c,b+WIRE,WIRE);memcpy(c+WIRE,b,WIRE);
 if(!check(chain(c,CHAIN)==HOLD_INVALID,"REVERSED_CHAIN_REJECTED"))return 1;
 memcpy(c,b,WIRE);memcpy(c+WIRE,b,WIRE);
 if(!check(chain(c,CHAIN)==HOLD_INVALID,"DUPLICATE_INTENT_REJECTED"))return 1;
 memcpy(c,b,CHAIN);bad.seq=3;if(!encode(bad,c+WIRE))return 1;
 if(!check(chain(c,CHAIN)==HOLD_INVALID,"SEQUENCE_GAP_REJECTED"))return 1;
 bad=observed;bad.owner=4;if(!encode(bad,c+WIRE))return 1;
 if(!check(chain(c,CHAIN)==HOLD_CONFLICT,"OWNER_CONFLICT_HELD"))return 1;
 bad=observed;bad.tx=8;if(!encode(bad,c+WIRE))return 1;
 if(!check(chain(c,CHAIN)==HOLD_CONFLICT,"TRANSACTION_CONFLICT_HELD"))return 1;
 ok=1;for(size_t i=0;i<CHAIN;i++){memcpy(c,b,CHAIN);c[i]^=1u;ok=ok&&chain(c,CHAIN)==HOLD_INVALID;}
 if(!check(ok,"SELECTED_BIT_CORRUPTION_REJECTED"))return 1;
 if(!check(save_chain(b)&&!save_chain(c)&&read_chain(saved)&&!memcmp(saved,b,CHAIN)&&chain(saved,CHAIN)==HOLD_OBSERVED&&!production_authorized(HOLD_OBSERVED),"FIXTURE_READ_ONLY_REOPEN"))return 1;
 if(cases!=10)return 1;
 puts("TUR025_RUNTIME_PASS=10/10; FIXTURE_ONLY; PRODUCTION_AUTHORIZATION=BLOCKED; BLUETOOTH=NOT_RUN");return 0;
}
static unsigned char legacy_bytes[1024];
static DWORD legacy_count;
static const char *snapshot(HANDLE root){
 HANDLE f=NULL; BY_HANDLE_FILE_INFORMATION a,b; LARGE_INTEGER size,after; DWORD got=0; unsigned char data[1025]; const char *result="UNQUALIFIED_HOLD";
 NTSTATUS st=relative(root,L"fixture.pending",&f,GENERIC_READ|READ_CONTROL|SYNCHRONIZE,0,Q_OPEN,Q_NONDIR,NULL);
 if(st==Q_MISSING){if(f)CloseHandle(f);return "ABSENT_HOLD";}
 if(st!=0||!metadata(f,0,&a)||!private_acl(f))goto done;
 if(!GetFileSizeEx(f,&size)||size.QuadPart<0||size.QuadPart>1024)goto done;
 if(!ReadFile(f,data,(DWORD)sizeof data,&got,NULL)||size.QuadPart!=(LONGLONG)got||!GetFileSizeEx(f,&after)||after.QuadPart!=size.QuadPart||!metadata(f,0,&b)||!private_acl(f))goto done;
 if(a.dwVolumeSerialNumber!=b.dwVolumeSerialNumber||a.nFileIndexHigh!=b.nFileIndexHigh||a.nFileIndexLow!=b.nFileIndexLow)goto done;
 if(!got){result="EMPTY_HOLD";goto done;}
 if(got>=4&&!memcmp(data,"X5J1",4)){
  Decision d=chain(data,(size_t)got);
  result=d==HOLD_PENDING?"BINARY_PENDING_HOLD":d==HOLD_OBSERVED?"BINARY_OBSERVED_HOLD":"BINARY_INVALID_HOLD";
 }else { memcpy(legacy_bytes,data,got); legacy_count=got; result="LEGACY_UNPARSED_HOLD"; }
 done:if(f)CloseHandle(f);return result;
}
int wmain(void){
 WCHAR path[MAX_PATH],temp[MAX_PATH],prefix[MAX_PATH]; DWORD n; HANDLE token=NULL; PTOKEN_USER tu=NULL; int rc=1;
 n=GetEnvironmentVariableW(L"RUNNER_TEMP",temp,MAX_PATH);if(!n||n>=MAX_PATH)return 1;
 n=GetEnvironmentVariableW(L"X5_TUR026_ROOT",path,MAX_PATH);if(!n||n>=MAX_PATH||wcslen(path)<4||path[1]!=L':'||path[2]!=L'\\')return 1;
 if(FAILED(StringCchPrintfW(prefix,MAX_PATH,L"%ls\\X5-TUR026-",temp))||_wcsnicmp(path,prefix,wcslen(prefix))||wcslen(path)!=wcslen(prefix)+32||wcsspn(path+wcslen(prefix),L"0123456789abcdef")!=32)return 1;
 if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))goto done;
 if(GetTokenInformation(token,TokenUser,NULL,0,&n)||GetLastError()!=ERROR_INSUFFICIENT_BUFFER||!n)goto done;
 tu=(PTOKEN_USER)HeapAlloc(GetProcessHeap(),0,n);if(!tu||!GetTokenInformation(token,TokenUser,tu,n,&n))goto done;user=tu->User.Sid;
 if(!walk(path))goto done;
 const char *status=snapshot(held[used-1]);
 /* Fixed fault experiment: only a valid synthetic pending record reaches this milestone. */
 if(strcmp(status,"BINARY_PENDING_HOLD")!=0)goto done;
 if(fputs("X5JBR1|",stdout)==EOF||fflush(stdout)!=0)goto done;
 Sleep(30000);rc=73;
 done:while(used)CloseHandle(held[--used]);if(tu)HeapFree(GetProcessHeap(),0,tu);if(token)CloseHandle(token);return rc;
}

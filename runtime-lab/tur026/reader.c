/* Inert fixed-name reader only. No production paths or device actions. */
#define wmain tur022_fixture_main
#include "../tur022/crash_journal.c"
#undef wmain
#define main tur025_fixture_main
#include "../tur025/chain.c"
#undef main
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
 }else result="LEGACY_UNPARSED_HOLD"; /* No claim of legacy validity. */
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
 puts(snapshot(held[used-1]));rc=0;
 done:while(used)CloseHandle(held[--used]);if(tu)HeapFree(GetProcessHeap(),0,tu);if(token)CloseHandle(token);return rc;
}

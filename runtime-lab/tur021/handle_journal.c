/* Inert NTFS qualification only. No production paths, Bluetooth, or rollback. */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <strsafe.h>
#define Q_OBJ_DONT_REPARSE 0x1000UL
#define Q_DIR 0x00000001UL
#define Q_WRITE_THROUGH 0x00000002UL
#define Q_SYNC 0x00000020UL
#define Q_NONDIR 0x00000040UL
#define Q_OPEN_REPARSE 0x00200000UL
#define Q_OPEN 1UL
#define Q_CREATE 2UL
#define Q_COLLISION ((NTSTATUS)0xC0000035L)
static HANDLE held[128]; static unsigned used;
static PSID user; static PSECURITY_DESCRIPTOR sd;
static int cases;
static const char payload[]="X5_TUR021_INERT_RECORD";
static int check(int ok,const char *label){if(!ok){fprintf(stderr,"FAIL %s\n",label);return 0;}printf("PASS %s\n",label);cases++;return 1;}
static int metadata(HANDLE h,int dir,BY_HANDLE_FILE_INFORMATION *info){
 return h&&h!=INVALID_HANDLE_VALUE&&GetFileType(h)==FILE_TYPE_DISK&&GetFileInformationByHandle(h,info)&&!(info->dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)&&!!(info->dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)==dir&&(dir||info->nNumberOfLinks==1);
}
static int private_acl(HANDLE h){
 PSECURITY_DESCRIPTOR s=NULL; PSID owner=NULL; PACL a=NULL; SECURITY_DESCRIPTOR_CONTROL c=0; DWORD rev=0; BOOL present=FALSE,def=FALSE; int ok=0; LPVOID raw=NULL;
 if(GetSecurityInfo(h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,NULL,&a,NULL,&s)!=ERROR_SUCCESS)goto done;
 if(!owner||!EqualSid(owner,user)||!GetSecurityDescriptorControl(s,&c,&rev)||!(c&SE_DACL_PROTECTED)||!GetSecurityDescriptorDacl(s,&present,&a,&def)||!present||!a||!IsValidAcl(a)||a->AceCount!=1||!GetAce(a,0,&raw))goto done;
 ACCESS_ALLOWED_ACE *ace=(ACCESS_ALLOWED_ACE*)raw;
 if(ace->Header.AceType!=ACCESS_ALLOWED_ACE_TYPE||ace->Header.AceSize<sizeof(ACCESS_ALLOWED_ACE)||(ace->Header.AceFlags&(INHERITED_ACE|INHERIT_ONLY_ACE)))goto done;
 PSID sid=&ace->SidStart;if(!IsValidSid(sid)||GetLengthSid(sid)>ace->Header.AceSize-FIELD_OFFSET(ACCESS_ALLOWED_ACE,SidStart)||!EqualSid(sid,user))goto done;
 ok=(ace->Mask&FILE_ALL_ACCESS)==FILE_ALL_ACCESS;
 done:if(s)LocalFree(s);return ok;
}
static int component(const WCHAR *s){size_t n=wcslen(s);if(!n||n>240||!wcscmp(s,L".")||!wcscmp(s,L"..")||s[n-1]==L'.'||s[n-1]==L' ')return 0;return !wcspbrk(s,L"\\/:*?\"<>|");}
static NTSTATUS relative(HANDLE parent,const WCHAR *name,HANDLE *out,ACCESS_MASK access,ULONG share,ULONG disposition,ULONG options,PSECURITY_DESCRIPTOR sec){
 UNICODE_STRING u; OBJECT_ATTRIBUTES a; IO_STATUS_BLOCK io; *out=NULL;
 if(!component(name))return (NTSTATUS)0xC000000DL;
 u.Length=(USHORT)(wcslen(name)*sizeof(WCHAR));u.MaximumLength=u.Length;u.Buffer=(PWSTR)name;
 ZeroMemory(&a,sizeof a);a.Length=sizeof a;a.RootDirectory=parent;a.ObjectName=&u;a.Attributes=OBJ_CASE_INSENSITIVE|Q_OBJ_DONT_REPARSE;a.SecurityDescriptor=sec;
 return NtCreateFile(out,access,&a,&io,NULL,FILE_ATTRIBUTE_NORMAL,share,disposition,options|Q_SYNC|Q_OPEN_REPARSE,NULL,0);
}
static int walk(WCHAR *path){
 WCHAR volume[4]={path[0],L':',L'\\',0},fs[32];BY_HANDLE_FILE_INFORMATION info;
 if(GetDriveTypeW(volume)!=DRIVE_FIXED||!GetVolumeInformationW(volume,NULL,0,NULL,NULL,NULL,fs,32)||_wcsicmp(fs,L"NTFS"))return 0;
 HANDLE h=CreateFileW(volume,FILE_TRAVERSE|FILE_READ_ATTRIBUTES|SYNCHRONIZE,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
 if(h==INVALID_HANDLE_VALUE)return 0;held[used++]=h;if(!metadata(h,1,&info))return 0;
 size_t len=wcslen(path);for(size_t start=3,i=3;i<=len;i++)if(i==len||path[i]==L'\\'){
  WCHAR saved=path[i];path[i]=0;HANDLE next=NULL;
  NTSTATUS st=relative(held[used-1],path+start,&next,FILE_TRAVERSE|FILE_READ_ATTRIBUTES|SYNCHRONIZE|(i==len?READ_CONTROL:0),FILE_SHARE_READ|FILE_SHARE_WRITE,Q_OPEN,Q_DIR,NULL);path[i]=saved;
  if(st!=0||!next||used>=128){if(next)CloseHandle(next);return 0;}held[used++]=next;if(!metadata(next,1,&info))return 0;start=i+1;
 }
 return private_acl(held[used-1]);
}
static int same(const BY_HANDLE_FILE_INFORMATION *a,const BY_HANDLE_FILE_INFORMATION *b){return a->dwVolumeSerialNumber==b->dwVolumeSerialNumber&&a->nFileIndexHigh==b->nFileIndexHigh&&a->nFileIndexLow==b->nFileIndexLow;}
static int read_payload(HANDLE h){char b[sizeof payload]={0};DWORD n=0;LARGE_INTEGER zero;zero.QuadPart=0;return SetFilePointerEx(h,zero,NULL,FILE_BEGIN)&&ReadFile(h,b,sizeof b,&n,NULL)&&n==sizeof payload-1&&!memcmp(b,payload,n);}
int wmain(void){
 WCHAR path[MAX_PATH],temp[MAX_PATH],prefix[MAX_PATH],sddl[256];DWORD n;HANDLE token=NULL,file=NULL,probe=NULL;PTOKEN_USER tu=NULL;LPWSTR sid=NULL;int rc=1;BY_HANDLE_FILE_INFORMATION first,again,meta;
 n=GetEnvironmentVariableW(L"RUNNER_TEMP",temp,MAX_PATH);if(!n||n>=MAX_PATH)return 1;
 n=GetEnvironmentVariableW(L"X5_TUR021_ROOT",path,MAX_PATH);if(!n||n>=MAX_PATH||wcslen(path)<4||path[1]!=L':'||path[2]!=L'\\')return 1;
 if(FAILED(StringCchPrintfW(prefix,MAX_PATH,L"%ls\\X5-TUR021-",temp))||_wcsnicmp(path,prefix,wcslen(prefix))||wcslen(path)!=wcslen(prefix)+32||wcsspn(path+wcslen(prefix),L"0123456789abcdef")!=32)return 1;
 if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))goto done;
 if(GetTokenInformation(token,TokenUser,NULL,0,&n)||GetLastError()!=ERROR_INSUFFICIENT_BUFFER||!n)goto done;
 tu=(PTOKEN_USER)HeapAlloc(GetProcessHeap(),0,n);if(!tu||!GetTokenInformation(token,TokenUser,tu,n,&n))goto done;user=tu->User.Sid;
 if(!ConvertSidToStringSidW(user,&sid)||FAILED(StringCchPrintfW(sddl,256,L"O:%lsD:P(A;;FA;;;%ls)",sid,sid))||!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl,SDDL_REVISION_1,&sd,NULL))goto done;
 if(!check(walk(path),"HELD_ANCESTORS_AND_PRIVATE_ROOT"))goto done;
 HANDLE root=held[used-1];NTSTATUS st=relative(root,L"junction",&probe,FILE_TRAVERSE|FILE_READ_ATTRIBUTES|SYNCHRONIZE,FILE_SHARE_READ|FILE_SHARE_WRITE,Q_OPEN,Q_DIR,NULL);
 /* Existing fixture junction must not resolve to an ordinary directory. */
 int rejected=st==(NTSTATUS)0xC000050BL || (st==0&&probe&&GetFileInformationByHandle(probe,&meta)&&(meta.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT));if(probe){CloseHandle(probe);probe=NULL;}
 st=relative(root,L"target",&probe,FILE_TRAVERSE|FILE_READ_ATTRIBUTES|SYNCHRONIZE,FILE_SHARE_READ|FILE_SHARE_WRITE,Q_OPEN,Q_DIR,NULL);
 rejected=rejected&&st==0&&metadata(probe,1,&meta);if(probe){CloseHandle(probe);probe=NULL;}
 if(!check(rejected,"REPARSE_DIRECTORY_REJECTED"))goto done;
 probe=CreateFileW(path,DELETE,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,NULL);
 DWORD err=GetLastError();int denied=probe==INVALID_HANDLE_VALUE&&err==ERROR_SHARING_VIOLATION;if(probe!=INVALID_HANDLE_VALUE)CloseHandle(probe);probe=NULL;
 if(!check(denied,"HELD_ROOT_DELETE_ACCESS_DENIED"))goto done;
 st=relative(root,L"fixture.pending",&file,GENERIC_READ|GENERIC_WRITE|READ_CONTROL|SYNCHRONIZE,0,Q_CREATE,Q_NONDIR|Q_WRITE_THROUGH,sd);
 if(st!=0||!metadata(file,0,&first)||!private_acl(file))goto done;
 DWORD written=0;if(!check(WriteFile(file,payload,sizeof payload-1,&written,NULL)&&written==sizeof payload-1&&FlushFileBuffers(file)&&read_payload(file),"RELATIVE_CREATE_FLUSH_HANDLE_READ"))goto done;
 CloseHandle(file);file=NULL;
 st=relative(root,L"fixture.pending",&probe,GENERIC_READ|GENERIC_WRITE|READ_CONTROL|SYNCHRONIZE,0,Q_CREATE,Q_NONDIR,sd);if(probe){CloseHandle(probe);probe=NULL;}
 if(!check(st==Q_COLLISION,"CREATE_NEW_DUPLICATE_REJECTED"))goto done;
 st=relative(root,L"fixture.pending",&file,GENERIC_READ|READ_CONTROL|SYNCHRONIZE,0,Q_OPEN,Q_NONDIR,NULL);
 if(!check(st==0&&metadata(file,0,&again)&&private_acl(file)&&same(&first,&again)&&read_payload(file),"REOPEN_SAME_FILE_ID_AND_BYTES"))goto done;
 if(cases!=6)goto done;puts("TUR021_RUNTIME_PASS=6/6; ISOLATED_NTFS_ONLY; PRODUCTION_JOURNAL=BLOCKED; BLUETOOTH=NOT_RUN");rc=0;
 done:if(file)CloseHandle(file);if(probe)CloseHandle(probe);while(used)CloseHandle(held[--used]);if(sd)LocalFree(sd);if(sid)LocalFree(sid);if(tu)HeapFree(GetProcessHeap(),0,tu);if(token)CloseHandle(token);return rc;
}

/* Windows SDK qualification only. Read-only audit of a private local NTFS test
 * directory and an optional lease.lock. No Bluetooth or production journal use.
 * Snapshot validation is NOT an authorization to mutate later. */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <stdio.h>
#include <wchar.h>
#include <strsafe.h>
static int approved_dacl(HANDLE h, PSID user){
 PSECURITY_DESCRIPTOR sd=NULL;PSID owner=NULL;PACL acl=NULL;SECURITY_DESCRIPTOR_CONTROL control=0;DWORD rev=0;BOOL present=FALSE,def=FALSE;
 BYTE sys[SECURITY_MAX_SID_SIZE],admin[SECURITY_MAX_SID_SIZE];DWORD sn=sizeof sys,an=sizeof admin;
 int ok=0,own_allow=0;
 if(!CreateWellKnownSid(WinLocalSystemSid,NULL,sys,&sn)||!CreateWellKnownSid(WinBuiltinAdministratorsSid,NULL,admin,&an))return 0;
 if(GetSecurityInfo(h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,NULL,&acl,NULL,&sd)!=ERROR_SUCCESS)goto done;
 if(!owner||!EqualSid(owner,user)||!GetSecurityDescriptorControl(sd,&control,&rev)||!(control&SE_DACL_PROTECTED)||!GetSecurityDescriptorDacl(sd,&present,&acl,&def)||!present||!acl||!IsValidAcl(acl))goto done;
 for(DWORD i=0;i<acl->AceCount;i++){
  LPVOID raw=NULL;if(!GetAce(acl,i,&raw))goto done;ACE_HEADER *hdr=(ACE_HEADER*)raw;
  if(hdr->AceType!=ACCESS_ALLOWED_ACE_TYPE||hdr->AceSize<sizeof(ACCESS_ALLOWED_ACE)||hdr->AceFlags&INHERITED_ACE)goto done;
  ACCESS_ALLOWED_ACE *ace=(ACCESS_ALLOWED_ACE*)raw;PSID sid=&ace->SidStart;
  if(!IsValidSid(sid)||GetLengthSid(sid)>hdr->AceSize-FIELD_OFFSET(ACCESS_ALLOWED_ACE,SidStart))goto done;
  if(EqualSid(sid,user)){if(!(hdr->AceFlags&INHERIT_ONLY_ACE))own_allow=1;}
  else if(!EqualSid(sid,sys)&&!EqualSid(sid,admin))goto done;
 }
 ok=own_allow;
 done:if(sd)LocalFree(sd);return ok;
}
static int metadata(HANDLE h,int directory){
 BY_HANDLE_FILE_INFORMATION info;
 return GetFileType(h)==FILE_TYPE_DISK&&GetFileInformationByHandle(h,&info)&&!(info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)&&!!(info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)==directory&&(directory||info.nNumberOfLinks==1);
}
int wmain(int argc,wchar_t **argv){
 WCHAR path[MAX_PATH],volume[4],fs[32],leaf[MAX_PATH];HANDLE held[MAX_PATH/2]={0},token=NULL,f=INVALID_HANDLE_VALUE;PTOKEN_USER tu=NULL;DWORD n=0;unsigned count=0;int rc=3;
 if(argc!=2||FAILED(StringCchCopyW(path,MAX_PATH,argv[1])))return 3;
 size_t len=wcslen(path);if(len<4||path[1]!=L':'||path[2]!=L'\\'||path[len-1]==L'\\'||wcschr(path,L'/')||wcschr(path+2,L':'))return 3;
 if(!((path[0]>=L'A'&&path[0]<=L'Z')||(path[0]>=L'a'&&path[0]<=L'z')))return 3;
 volume[0]=path[0];volume[1]=L':';volume[2]=L'\\';volume[3]=0;
 if(GetDriveTypeW(volume)!=DRIVE_FIXED||!GetVolumeInformationW(volume,NULL,0,NULL,NULL,NULL,fs,32)||_wcsicmp(fs,L"NTFS"))return 3;
 if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))goto done;
 if(GetTokenInformation(token,TokenUser,NULL,0,&n)||GetLastError()!=ERROR_INSUFFICIENT_BUFFER||!n)goto done;
 tu=(PTOKEN_USER)HeapAlloc(GetProcessHeap(),0,n);if(!tu||!GetTokenInformation(token,TokenUser,tu,n,&n))goto done;
 /* Reject ambiguous path syntax; retain non-delete-sharing handles for ancestors. */
 for(size_t start=3,i=3;i<=len;i++)if(i==len||path[i]==L'\\'){
  size_t width=i-start;if(!width||path[i-1]==L'.'||path[i-1]==L' '||count>=MAX_PATH/2)goto done;
  WCHAR saved=path[i];path[i]=0;
  DWORD access=FILE_READ_ATTRIBUTES|(i==len?READ_CONTROL:0);
  HANDLE h=CreateFileW(path,access,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,NULL);path[i]=saved;
  if(h==INVALID_HANDLE_VALUE)goto done;
  held[count++]=h;if(!metadata(h,1))goto done;
  if(i==len&&!approved_dacl(h,tu->User.Sid))goto done;
  start=i+1;
 }
 if(FAILED(StringCchPrintfW(leaf,MAX_PATH,L"%ls\\lease.lock",path)))goto done;
 f=CreateFileW(leaf,READ_CONTROL|FILE_READ_ATTRIBUTES,0,NULL,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,NULL);
 if(f==INVALID_HANDLE_VALUE){if(GetLastError()!=ERROR_FILE_NOT_FOUND)goto done;}
 else if(!metadata(f,0)||!approved_dacl(f,tu->User.Sid))goto done;
 rc=0;
 done:if(f!=INVALID_HANDLE_VALUE)CloseHandle(f);while(count)CloseHandle(held[--count]);if(tu)HeapFree(GetProcessHeap(),0,tu);if(token)CloseHandle(token);
 puts(rc==0?"PRIVATE_PATH_SNAPSHOT_ONLY":"PATH_NOT_QUALIFIED");return rc;
}

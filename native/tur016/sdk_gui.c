/* Windows SDK laboratory. Standard-user, read-only. No pairing/profile writes.
 * Compile with actual Windows SDK, never activate mutation code. */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <strsafe.h>
#include <wchar.h>
#include "../tur015/supervisor_core.h"
#include "stop_policy.h"
/* Separate TU reuses exact previously tested scan implementation. */
#ifndef X5_OFFLINE_SMOKE
extern int x5_worker_scan(int active);
#endif
typedef struct {HANDLE job; LPPROC_THREAD_ATTRIBUTE_LIST attrs; BOOL initialized; PROCESS_INFORMATION pi; WCHAR path[32768]; WCHAR cmd[32768];} Context;
static Context ctx;
static int prep(void *v){Context*c=v;SIZE_T n=0;JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim={0};
 DWORD len=GetModuleFileNameW(NULL,c->path,32768);if(!len||len>=32768)return 0;
 c->job=CreateJobObjectW(NULL,NULL);if(!c->job)return 0;
 lim.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_ACTIVE_PROCESS;lim.BasicLimitInformation.ActiveProcessLimit=1;
 if(!SetInformationJobObject(c->job,JobObjectExtendedLimitInformation,&lim,sizeof(lim)))return 0;
 if(InitializeProcThreadAttributeList(NULL,1,0,&n)||GetLastError()!=ERROR_INSUFFICIENT_BUFFER||!n||n>1048576)return 0;
 c->attrs=HeapAlloc(GetProcessHeap(),0,n);if(!c->attrs)return 0;
 if(!InitializeProcThreadAttributeList(c->attrs,1,0,&n))return 0;c->initialized=TRUE;
 return !!UpdateProcThreadAttribute(c->attrs,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&c->job,sizeof(c->job),NULL,NULL);
}
static int create(void*v,int active){Context*c=v;STARTUPINFOEXW si={0};si.StartupInfo.cb=sizeof(si);si.lpAttributeList=c->attrs;
 if(FAILED(StringCchPrintfW(c->cmd,32768,L"\"%ls\" %ls",c->path,active?L"--x5-worker-active":L"--x5-worker-cache")))return 0;
 return !!CreateProcessW(c->path,c->cmd,NULL,NULL,FALSE,EXTENDED_STARTUPINFO_PRESENT|CREATE_SUSPENDED,NULL,NULL,&si.StartupInfo,&c->pi);
}
static int member(void*v){Context*c=v;BOOL b=FALSE;return IsProcessInJob(c->pi.hProcess,c->job,&b)&&b;}
static int resume(void*v){Context*c=v;return ResumeThread(c->pi.hThread)==1;}
static int wait_worker(void*v,unsigned ms){Context*c=v;DWORD w=WaitForSingleObject(c->pi.hProcess,ms);return w==WAIT_OBJECT_0?X5_SIGNALED:w==WAIT_TIMEOUT?X5_EXPIRED:X5_WAIT_FAILED;}
static int code(void*v,unsigned*out){Context*c=v;DWORD d;if(!GetExitCodeProcess(c->pi.hProcess,&d))return 0;*out=(unsigned)d;return 1;}
static int job_stop(void*v){Context*c=v;return !!TerminateJobObject(c->job,26);}
static int process_stop(void*v){Context*c=v;return !!TerminateProcess(c->pi.hProcess,26);}
static int stop(void*v){X5StopOps s={v,member,job_stop,process_stop};return x5_request_stop(&s);}
static int cleanup(void*v){Context*c=v;int ok=1;if(c->pi.hThread&&!CloseHandle(c->pi.hThread))ok=0;if(c->pi.hProcess&&!CloseHandle(c->pi.hProcess))ok=0;if(c->initialized)DeleteProcThreadAttributeList(c->attrs);if(c->attrs&&!HeapFree(GetProcessHeap(),0,c->attrs))ok=0;if(c->job&&!CloseHandle(c->job))ok=0;return ok;}
static int run_supervised(int active,unsigned *result){
 /* Each launch has fresh handles, attribute state and command buffers. */
 ZeroMemory(&ctx,sizeof(ctx));
 X5Ops o={&ctx,prep,create,member,resume,wait_worker,code,stop,cleanup};
 return x5_supervise(&o,active,result);
}
#ifndef X5_OFFLINE_SMOKE
static const WCHAR title[]=L"X5 Windows Compatibility v0.9.7 - LAB";
#endif
int WINAPI wWinMain(HINSTANCE instance,HINSTANCE previous,PWSTR command,int show){
 (void)instance;(void)previous;(void)show;
#ifdef X5_OFFLINE_SMOKE
 /* Same adapter and fixed worker arguments, but NO Bluetooth scan is linked.
  * Active worker sleeps beyond the actual 30s budget. No GUI or mutations. */
 if(!wcscmp(command,L"--x5-worker-active")){Sleep(60000);return X5_BAD_RESULT;}
 if(!wcscmp(command,L"--x5-worker-cache"))return (int)(X5_SUMMARY_MARK|(X5_NOT_FOUND<<3));
 if(*command)return X5_BAD_RESULT;
 unsigned result=0;int rc=run_supervised(0,&result);
 if(rc!=X5_OK||result!=(X5_SUMMARY_MARK|(X5_NOT_FOUND<<3)))return 40;
 rc=run_supervised(1,&result);
 if(rc!=X5_TIMEOUT||result!=0xffffffffu)return 41;
 return 0;
#else
 if(!wcscmp(command,L"--x5-worker-active"))return x5_worker_scan(1);
 if(!wcscmp(command,L"--x5-worker-cache"))return x5_worker_scan(0);
 if(*command)return X5_BAD_RESULT;
 int choice=MessageBoxW(NULL,L"Yes: active scan (30 s wait budget)\nNo: cached scan (20 s wait budget)\nCancel: exit\n\nRead-only; no pairing or profile changes.",title,MB_YESNOCANCEL|MB_ICONQUESTION|MB_DEFBUTTON3);
 if(choice!=IDYES&&choice!=IDNO)return 0;
 unsigned result;int rc=run_supervised(choice==IDYES,&result);
 const WCHAR*msg=L"Scan unavailable or incomplete. No connection conclusion. No automatic retry.";
 WCHAR report[512];
 if(rc==X5_OK&&!x5_status(result)){
  const WCHAR*kind=L"No X5 name match returned.";
  if(x5_kind(result)==X5_AMBIGUOUS)kind=L"Multiple X5 identities; selection refused.";
  if(x5_kind(result)==X5_CONFLICT)kind=L"Conflicting device state; selection refused.";
  if(x5_kind(result)==X5_UNIQUE)kind=L"One name match (identity not proven).";
  if(x5_kind(result)==X5_UNIQUE){
   if(FAILED(StringCchPrintfW(report,512,L"%ls\nReported authenticated: %ls\nReported connected: %ls\nA2DP: %ls; HFP: %ls; HSP: %ls; AVRCP: %ls\nNo live SDP or audio proof. Open Windows Bluetooth settings?",kind,(result&X5_AUTH)?L"yes":L"no",(result&X5_CONNECTED)?L"yes":L"no",(result&X5_PROFILES_KNOWN)?((result&X5_A2DP)?L"listed":L"not listed"):L"unknown",(result&X5_PROFILES_KNOWN)?((result&X5_HFP)?L"listed":L"not listed"):L"unknown",(result&X5_PROFILES_KNOWN)?((result&X5_HSP)?L"listed":L"not listed"):L"unknown",(result&X5_PROFILES_KNOWN)?((result&X5_AVRCP)?L"listed":L"not listed"):L"unknown")))return X5_BAD_RESULT;
  }else if(FAILED(StringCchPrintfW(report,512,L"%ls\nNo live SDP or audio proof. Open Windows Bluetooth settings?",kind)))return X5_BAD_RESULT;
  msg=report;
 }else if(rc==X5_TIMEOUT)msg=L"Scan wait expired; child termination observed. Bluetooth stack cancellation is not proven. No automatic retry.";
 else if(rc==X5_UNCONFIRMED||rc==X5_CLEANUP)msg=L"Worker termination or cleanup not confirmed. No automatic retry.";
 if(rc==X5_OK&&!x5_status(result)){if(MessageBoxW(NULL,msg,title,MB_YESNO|MB_DEFBUTTON2|MB_ICONINFORMATION)==IDYES){if((INT_PTR)ShellExecuteW(NULL,L"open",L"ms-settings:bluetooth",NULL,NULL,SW_SHOWNORMAL)<=32)return 27;}}
 else MessageBoxW(NULL,msg,title,MB_OK|MB_ICONWARNING);
 return rc==X5_OK?(int)x5_status(result):rc;
#endif
}

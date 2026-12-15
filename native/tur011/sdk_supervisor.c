/* SDK qualification only: the child is an inert fixture, never a Bluetooth
   mutation worker. No fallback to create-then-assign. Windows 10+ required. */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <wchar.h>
#include <strsafe.h>
static int sibling(WCHAR *dst,DWORD cap,const WCHAR *leaf){
 DWORD n=GetModuleFileNameW(NULL,dst,cap);if(!n||n>=cap)return 0;
 while(n&&dst[n-1]!=L'\\')--n;if(!n)return 0;
 return SUCCEEDED(StringCchCopyW(dst+n,cap-n,leaf));
}
static int run_fixture(DWORD timeout,BOOL slow){
 WCHAR worker[32768];if(!sibling(worker,32768,L"X5JobFixture-v092.exe"))return 30;
 HANDLE job=NULL;SIZE_T bytes=0;LPPROC_THREAD_ATTRIBUTE_LIST attrs=NULL;
 BOOL initialized=FALSE;PROCESS_INFORMATION pi={0};int rc=31;
 JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim={0};
 job=CreateJobObjectW(NULL,NULL);if(!job)goto done;
 lim.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
 lim.BasicLimitInformation.ActiveProcessLimit=1;
 if(!SetInformationJobObject(job,JobObjectExtendedLimitInformation,&lim,sizeof(lim)))goto done;
 if(InitializeProcThreadAttributeList(NULL,1,0,&bytes)||GetLastError()!=ERROR_INSUFFICIENT_BUFFER||!bytes)goto done;
 attrs=(LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(),0,bytes);if(!attrs)goto done;
 if(!InitializeProcThreadAttributeList(attrs,1,0,&bytes))goto done;initialized=TRUE;
 if(!UpdateProcThreadAttribute(attrs,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&job,sizeof(job),NULL,NULL))goto done;
 STARTUPINFOEXW si={0};si.StartupInfo.cb=sizeof(si);si.lpAttributeList=attrs;
 WCHAR cmd[64]=L"X5JobFixture-v092.exe";if(slow && FAILED(StringCchCatW(cmd,64,L" slow")))goto done;
 if(!CreateProcessW(worker,cmd,NULL,NULL,FALSE,EXTENDED_STARTUPINFO_PRESENT|CREATE_SUSPENDED,NULL,NULL,&si.StartupInfo,&pi))goto done;
 /* Creation-time membership, followed by an explicit check before resume. */
 BOOL member=FALSE;if(!IsProcessInJob(pi.hProcess,job,&member)||!member||ResumeThread(pi.hThread)!=1){
  TerminateJobObject(job,34);
  if(WaitForSingleObject(pi.hProcess,1000)!=WAIT_OBJECT_0)TerminateProcess(pi.hProcess,34);
  rc=WaitForSingleObject(pi.hProcess,5000)==WAIT_OBJECT_0?34:37;goto done;
 }
 DWORD w=WaitForSingleObject(pi.hProcess,timeout),exitcode=0;
 if(w==WAIT_OBJECT_0&&GetExitCodeProcess(pi.hProcess,&exitcode)){rc=exitcode==0?0:35;}
 else{BOOL killed=TerminateJobObject(job,36);DWORD ended=WaitForSingleObject(pi.hProcess,5000);rc=killed&&ended==WAIT_OBJECT_0?36:37;}
 done:
 if(pi.hThread)CloseHandle(pi.hThread);if(pi.hProcess)CloseHandle(pi.hProcess);
 if(initialized)DeleteProcThreadAttributeList(attrs);if(attrs)HeapFree(GetProcessHeap(),0,attrs);
 if(job)CloseHandle(job);return rc;
}
int wmain(void){int normal=run_fixture(30000,FALSE),slow=run_fixture(1000,TRUE);printf("JOB_NORMAL=%d; JOB_TIMEOUT=%d; NO_BLUETOOTH_MUTATION\n",normal,slow);return normal==0&&slow==36?0:1;}

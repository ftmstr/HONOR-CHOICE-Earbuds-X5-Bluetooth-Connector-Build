/* Harmless timeout fixture. No Bluetooth APIs. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wchar.h>
int wmain(int argc,wchar_t **argv){BOOL inJob=FALSE;if(!IsProcessInJob(GetCurrentProcess(),NULL,&inJob)||!inJob)return 1;if(argc==2&&!wcscmp(argv[1],L"slow")){Sleep(15000);return 0;}return argc==1?0:2;}

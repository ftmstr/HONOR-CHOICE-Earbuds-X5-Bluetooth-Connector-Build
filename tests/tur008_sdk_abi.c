#include <windows.h>
#include <bluetoothapis.h>
#include "../native/tur008/layout.h"
#define SAME(a,b,x,y) _Static_assert(OFF(a,x)==OFF(b,y),#x)
_Static_assert(sizeof(Device)==sizeof(BLUETOOTH_DEVICE_INFO),"Device");
_Static_assert(sizeof(Search)==sizeof(BLUETOOTH_DEVICE_SEARCH_PARAMS),"Search");
_Static_assert(sizeof(ServiceGuid)==sizeof(GUID),"GUID");
_Static_assert(sizeof(RadioParams)==sizeof(BLUETOOTH_FIND_RADIO_PARAMS),"RadioParams");
SAME(Device,BLUETOOTH_DEVICE_INFO,size,dwSize); SAME(Device,BLUETOOTH_DEVICE_INFO,addr,Address); SAME(Device,BLUETOOTH_DEVICE_INFO,cls,ulClassofDevice); SAME(Device,BLUETOOTH_DEVICE_INFO,connected,fConnected); SAME(Device,BLUETOOTH_DEVICE_INFO,remembered,fRemembered); SAME(Device,BLUETOOTH_DEVICE_INFO,auth,fAuthenticated); SAME(Device,BLUETOOTH_DEVICE_INFO,times,stLastSeen); SAME(Device,BLUETOOTH_DEVICE_INFO,name,szName);
SAME(Search,BLUETOOTH_DEVICE_SEARCH_PARAMS,size,dwSize); SAME(Search,BLUETOOTH_DEVICE_SEARCH_PARAMS,auth,fReturnAuthenticated); SAME(Search,BLUETOOTH_DEVICE_SEARCH_PARAMS,remembered,fReturnRemembered); SAME(Search,BLUETOOTH_DEVICE_SEARCH_PARAMS,unknown,fReturnUnknown); SAME(Search,BLUETOOTH_DEVICE_SEARCH_PARAMS,connected,fReturnConnected); SAME(Search,BLUETOOTH_DEVICE_SEARCH_PARAMS,inquiry,fIssueInquiry); SAME(Search,BLUETOOTH_DEVICE_SEARCH_PARAMS,timeout,cTimeoutMultiplier); SAME(Search,BLUETOOTH_DEVICE_SEARCH_PARAMS,radio,hRadio);
SAME(ServiceGuid,GUID,a,Data1); SAME(ServiceGuid,GUID,b,Data2); SAME(ServiceGuid,GUID,c,Data3); SAME(ServiceGuid,GUID,d,Data4);

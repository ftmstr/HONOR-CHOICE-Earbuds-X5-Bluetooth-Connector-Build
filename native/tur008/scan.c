/* Separate diagnostic; no pairing, profile writes, or identifiers printed. */
#include "layout.h"
#ifdef _WIN32
#define IMP __declspec(dllimport)
#define CALL __stdcall
#else
#define IMP
#define CALL
#endif
IMP XHANDLE CALL BluetoothFindFirstRadio(const RadioParams*,XHANDLE*);
IMP int CALL BluetoothFindNextRadio(XHANDLE,XHANDLE*);
IMP int CALL BluetoothFindRadioClose(XHANDLE);
IMP XHANDLE CALL BluetoothFindFirstDevice(const Search*,Device*);
IMP int CALL BluetoothFindNextDevice(XHANDLE,Device*);
IMP int CALL BluetoothFindDeviceClose(XHANDLE);
IMP U32 CALL BluetoothEnumerateInstalledServices(XHANDLE,const Device*,U32*,ServiceGuid*);
IMP U32 CALL GetLastError(void);
IMP int CALL CloseHandle(XHANDLE);
IMP XHANDLE CALL GetStdHandle(U32);
IMP int CALL WriteFile(XHANDLE,const void*,U32,U32*,void*);
IMP void CALL ExitProcess(U32);
static int output_ok=1;
#ifdef X5_EMBEDDED
static int x5_append(const char *s);
static void out(const char*s){if(!x5_append(s))output_ok=0;}
#else
static void out(const char*s){U32 n=0,w=0;while(s[n])n++;if(!WriteFile(GetStdHandle((U32)-11),s,n,&w,0)||w!=n)output_ok=0;}
#endif
static U16 lower(U16 x){return x>='A'&&x<='Z'?x+32:x;}
static int target(const Device*d){const char*s="honor choice earbuds x5";U32 i=0;while(i<248&&s[i]&&lower(d->name[i])==(U16)s[i])i++;return d->addr&&d->addr<=0xffffffffffffULL&&i<248&&!s[i]&&!d->name[i];}
static void zero(void*p,U32 n){U8*b=p;for(U32 i=0;i<n;i++)b[i]=0;}
static void reset(Device*d){zero(d,sizeof(*d));d->size=sizeof(*d);}
static int bt_uuid(const ServiceGuid*g,U32 id){static const U8 tail[8]={0x80,0,0,0x80,0x5f,0x9b,0x34,0xfb};if(g->a!=id||g->b||g->c!=0x1000)return 0;for(int i=0;i<8;i++)if(g->d[i]!=tail[i])return 0;return 1;}
static int profiles(XHANDLE r,const Device*d){ServiceGuid list[64];U32 n=64;zero(list,sizeof(list));U32 rc=BluetoothEnumerateInstalledServices(r,d,&n,list);if(rc||n>64){out("ENABLED_PROFILE_QUERY_INCOMPLETE_OR_ERROR\r\n");return 4;}int a=0,h=0,s=0,v=0;for(U32 i=0;i<n;i++){a|=bt_uuid(&list[i],0x110b);h|=bt_uuid(&list[i],0x111e);s|=bt_uuid(&list[i],0x1108);v|=bt_uuid(&list[i],0x110c)||bt_uuid(&list[i],0x110e)||bt_uuid(&list[i],0x110f);}out(a?"ENABLED_A2DP_SINK_YES\r\n":"ENABLED_A2DP_SINK_NOT_LISTED\r\n");out(h?"ENABLED_HFP_HF_YES\r\n":"ENABLED_HFP_HF_NOT_LISTED\r\n");out(s?"ENABLED_HSP_HS_YES\r\n":"ENABLED_HSP_HS_NOT_LISTED\r\n");out(v?"ENABLED_AVRCP_ROLE_YES\r\n":"ENABLED_AVRCP_ROLE_NOT_LISTED\r\n");return 0;}
static int scan(int active){RadioParams rp={sizeof(rp)};XHANDLE r=0,next=0,f=BluetoothFindFirstRadio(&rp,&r);if(!f){out("RADIO_UNAVAILABLE_OR_ERROR\r\n");return output_ok?2:6;}int rc=2;if(!r){out("RADIO_INVALID_HANDLE\r\n");goto radio_end;}if(BluetoothFindNextRadio(f,&next)){out("MULTIPLE_RADIOS_REFUSED\r\n");if(next)CloseHandle(next);goto radio_end;}if(GetLastError()!=259){out("RADIO_ENUM_INCOMPLETE\r\n");goto radio_end;}
 Search q={sizeof(q),1,1,(U32)!!active,1,(U32)!!active,(U8)(active?4:0),r};Device d,chosen;reset(&d);reset(&chosen);out(active?"INQUIRY_REQUESTED_NOMINAL_5_12_SECONDS\r\n":"CACHE_ONLY\r\n");XHANDLE df=BluetoothFindFirstDevice(&q,&d);if(!df){rc=GetLastError()==259?0:3;out(rc?"DEVICE_QUERY_ERROR\r\n":"NO_DEVICE_RETURNED\r\n");goto radio_end;}
 U32 rows=0;int matches=0,conflict=0,complete=0;for(;;){rows++;if(target(&d)){if(!matches){for(U32 j=0;j<sizeof(d);j++)((volatile U8*)&chosen)[j]=((const U8*)&d)[j];matches=1;}else if(chosen.addr!=d.addr)matches=2;else if(!!chosen.auth!=!!d.auth||!!chosen.connected!=!!d.connected||!!chosen.remembered!=!!d.remembered)conflict=1;}if(rows>=512)break;reset(&d);if(!BluetoothFindNextDevice(df,&d)){complete=GetLastError()==259;break;}}
 if(!BluetoothFindDeviceClose(df)||!complete){out("DEVICE_QUERY_INCOMPLETE\r\n");rc=3;goto radio_end;}rc=0;if(!matches)out("X5_NOT_RETURNED\r\n");else if(matches>1)out("X5_MULTIPLE_IDENTITIES\r\n");else if(conflict)out("X5_CONFLICTING_STATE\r\n");else{out("X5_NAME_MATCH_ONLY\r\n");out(chosen.connected?"REPORTED_CONNECTED_YES\r\n":"REPORTED_CONNECTED_NO\r\n");if(chosen.auth){out("REPORTED_AUTHENTICATED_YES\r\n");rc=profiles(r,&chosen);}else{out("REPORTED_AUTHENTICATED_NO\r\n");out("PAIRING_FEASIBILITY_ONLY_NO_MUTATION\r\n");}}
 radio_end: if(r&&!CloseHandle(r))rc=5;if(!BluetoothFindRadioClose(f))rc=5;out("NO_LIVE_SDP_OR_AUDIO_PROOF\r\n");return output_ok?rc:6;}
#if defined(_WIN32) && !defined(X5_EMBEDDED)
#ifndef ACTIVE_SCAN
#define ACTIVE_SCAN 0
#endif
void entry(void){ExitProcess((U32)scan(ACTIVE_SCAN));}
#endif

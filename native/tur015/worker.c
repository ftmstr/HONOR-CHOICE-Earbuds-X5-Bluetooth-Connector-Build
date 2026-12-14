/* Reuse exact read-only scan. Map only known output tokens into fixed protocol. */
#define X5_EMBEDDED 1
#include "../tur008/scan.c"
#include "summary.h"
static unsigned kind,flags,profile_fields;
static int eq(const char*a,const char*b){while(*a&&*a==*b){a++;b++;}return *a==*b;}
static int x5_append(const char*s){
 if(eq(s,"NO_DEVICE_RETURNED\r\n")||eq(s,"X5_NOT_RETURNED\r\n"))kind=X5_NOT_FOUND;
 else if(eq(s,"X5_MULTIPLE_IDENTITIES\r\n"))kind=X5_AMBIGUOUS;
 else if(eq(s,"X5_CONFLICTING_STATE\r\n"))kind=X5_CONFLICT;
 else if(eq(s,"X5_NAME_MATCH_ONLY\r\n"))kind=X5_UNIQUE;
 else if(eq(s,"REPORTED_CONNECTED_YES\r\n"))flags|=X5_CONNECTED;
 else if(eq(s,"REPORTED_AUTHENTICATED_YES\r\n"))flags|=X5_AUTH;
 else if(eq(s,"ENABLED_A2DP_SINK_YES\r\n")||eq(s,"ENABLED_A2DP_SINK_NOT_LISTED\r\n")){profile_fields|=1;if(eq(s,"ENABLED_A2DP_SINK_YES\r\n"))flags|=X5_A2DP;}
 else if(eq(s,"ENABLED_HFP_HF_YES\r\n")||eq(s,"ENABLED_HFP_HF_NOT_LISTED\r\n")){profile_fields|=2;if(eq(s,"ENABLED_HFP_HF_YES\r\n"))flags|=X5_HFP;}
 else if(eq(s,"ENABLED_HSP_HS_YES\r\n")||eq(s,"ENABLED_HSP_HS_NOT_LISTED\r\n")){profile_fields|=4;if(eq(s,"ENABLED_HSP_HS_YES\r\n"))flags|=X5_HSP;}
 else if(eq(s,"ENABLED_AVRCP_ROLE_YES\r\n")||eq(s,"ENABLED_AVRCP_ROLE_NOT_LISTED\r\n")){profile_fields|=8;if(eq(s,"ENABLED_AVRCP_ROLE_YES\r\n"))flags|=X5_AVRCP;}
 return 1;
}
int x5_worker_scan(int active){kind=flags=profile_fields=0;output_ok=1;int rc=scan(!!active);
 if(rc)return (int)(X5_SUMMARY_MARK|(unsigned)rc);
 if(profile_fields==15)flags|=X5_PROFILES_KNOWN;
 unsigned summary=X5_SUMMARY_MARK|(kind<<3)|flags;
 return x5_allowed_result(summary)?(int)summary:(int)(X5_SUMMARY_MARK|6u);
}

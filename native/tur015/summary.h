#ifndef X5_SUMMARY_H
#define X5_SUMMARY_H
/* Fixed, bounded worker-result protocol. No addresses or user strings. */
#define X5_SUMMARY_MARK 0x58350000u
#define X5_AUTH 0x40u
#define X5_CONNECTED 0x80u
#define X5_A2DP 0x100u
#define X5_HFP 0x200u
#define X5_HSP 0x400u
#define X5_AVRCP 0x800u
#define X5_PROFILES_KNOWN 0x1000u
enum {X5_NONE=0,X5_NOT_FOUND=1,X5_AMBIGUOUS=2,X5_CONFLICT=3,X5_UNIQUE=4};
static inline unsigned x5_status(unsigned c){return c&7u;}
static inline unsigned x5_kind(unsigned c){return (c>>3)&7u;}
static inline int x5_allowed_result(unsigned c){
 if((c&0xffffe000u)!=X5_SUMMARY_MARK)return 0;
 unsigned r=x5_status(c),k=x5_kind(c),flags=c&0x1fc0u;
 if(r)return (r>=2&&r<=6)&&k==0&&!flags;
 if(k<X5_NOT_FOUND||k>X5_UNIQUE)return 0;
 if(k!=X5_UNIQUE)return !flags;
 if(!(flags&X5_AUTH))return !(flags&0x1f00u);
 return !!(flags&X5_PROFILES_KNOWN);
}
#endif

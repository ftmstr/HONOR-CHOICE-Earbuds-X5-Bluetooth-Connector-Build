#ifndef X5_LAYOUT_H
#define X5_LAYOUT_H
typedef unsigned int U32; typedef unsigned short U16; typedef unsigned char U8; typedef unsigned long long U64; typedef void *XHANDLE;
typedef struct { U32 size; } RadioParams;
typedef struct { U32 size,auth,remembered,unknown,connected,inquiry; U8 timeout; XHANDLE radio; } Search;
typedef struct { U32 size; U64 addr; U32 cls,connected,remembered,auth; U16 times[16]; U16 name[248]; } Device;
typedef struct {U32 a; U16 b,c; U8 d[8];} ServiceGuid;
#if defined(_MSC_VER) && !defined(__clang__)
#include <stddef.h>
#define OFF(t,m) offsetof(t,m)
#else
#define OFF(t,m) __builtin_offsetof(t,m)
#endif
_Static_assert(sizeof(Device)==560 && OFF(Device,addr)==8 && OFF(Device,name)==64,"device layout");
_Static_assert(sizeof(Search)==(sizeof(void*)==4?32:40) && OFF(Search,radio)==(sizeof(void*)==4?28:32),"search layout");
_Static_assert(sizeof(ServiceGuid)==16,"guid layout");
#endif

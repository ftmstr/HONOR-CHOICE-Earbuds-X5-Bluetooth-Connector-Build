#ifndef X5_SUPERVISOR_CORE_H
#define X5_SUPERVISOR_CORE_H

#include "summary.h"
/* Portable process-control policy shared by Windows adapter and host tests. */
enum { X5_OK=0, X5_SETUP=20, X5_START=21, X5_TIMEOUT=22, X5_WAIT_ERROR=23, X5_UNCONFIRMED=24, X5_BAD_RESULT=25, X5_CLEANUP=26 };
enum { X5_SIGNALED=0, X5_EXPIRED=1, X5_WAIT_FAILED=2 };
typedef struct {
 void *ctx;
 int (*prepare)(void*); int (*create)(void*,int); int (*member)(void*); int (*resume)(void*);
 int (*wait)(void*,unsigned); int (*exit_code)(void*,unsigned*); int (*stop)(void*); int (*cleanup)(void*);
} X5Ops;
/* Result is only a scan status; never evidence of pairing or audio. */

static int x5_supervise(X5Ops *o,int active,unsigned *result){
 int rc=X5_SETUP, started=0, w; unsigned code=0; *result=0xffffffffu;
 if(!o->prepare(o->ctx))goto done;
 rc=X5_START;if(!o->create(o->ctx,active))goto done;started=1;
 if(!o->member(o->ctx)||!o->resume(o->ctx))goto stop;
 w=o->wait(o->ctx,active?30000u:20000u);
 if(w==X5_SIGNALED){started=0;rc=X5_BAD_RESULT;if(o->exit_code(o->ctx,&code)&&x5_allowed_result(code)){*result=code;rc=X5_OK;}goto done;}
 rc=w==X5_EXPIRED?X5_TIMEOUT:X5_WAIT_ERROR;
 stop: if(started){int killed=o->stop(o->ctx);int ended=o->wait(o->ctx,5000u);if(!killed||ended!=X5_SIGNALED)rc=X5_UNCONFIRMED;}
 done: if(!o->cleanup(o->ctx)){rc=X5_CLEANUP;*result=0xffffffffu;}return rc;
}
#endif

#ifndef X5_STOP_POLICY_H
#define X5_STOP_POLICY_H
/* Read-only worker only. A job termination request does not target a child
 * unless membership was positively observed. Direct fallback uses only the
 * process handle returned by this launch, never a PID or another process. */
typedef struct {void *ctx; int (*member)(void*); int (*job_stop)(void*); int (*process_stop)(void*);} X5StopOps;
static inline int x5_request_stop(X5StopOps *s){
 if(s->member(s->ctx) && s->job_stop(s->ctx))return 1;
 return !!s->process_stop(s->ctx);
}
#endif

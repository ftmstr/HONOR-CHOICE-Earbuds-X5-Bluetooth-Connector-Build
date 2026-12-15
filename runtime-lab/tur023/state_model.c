/* In-memory transaction policy model for inert fixtures only. No I/O or OS mutation. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef enum { ABSENT, EMPTY, INCOMPLETE, INTENT, OBSERVED, UNKNOWN } State;
typedef enum { HOLD_ABSENT, HOLD_INVALID, HOLD_PENDING, HOLD_CONFLICT, HOLD_OBSERVED } Decision;
typedef struct { State state; uint32_t tx, owner, seq; } Record;
/* The numeric identifiers are synthetic labels, not authenticated ownership. */
static int valid(Record r) {
    return (r.state==INTENT || r.state==OBSERVED) && r.tx!=0 && r.owner!=0 && r.seq!=0;
}
static Decision classify(Record r) {
    if(r.state==ABSENT) return HOLD_ABSENT;
    if(!valid(r)) return HOLD_INVALID;
    return r.state==OBSERVED ? HOLD_OBSERVED : HOLD_PENDING;
}
/* A later observation may be classified, never authorize replay/rollback/delete. */
static Decision observe(Record prev, Record next, int identity_verified) {
    if(!valid(prev)||!valid(next)) return HOLD_INVALID;
    if(!identity_verified || prev.tx!=next.tx || prev.owner!=next.owner) return HOLD_CONFLICT;
    if(prev.state!=INTENT || next.state!=OBSERVED || prev.seq==UINT32_MAX || next.seq!=prev.seq+1u) return HOLD_INVALID;
    return HOLD_OBSERVED;
}
static int production_authorized(Decision d) { (void)d; return 0; }
static int cases;
static int check(int ok,const char *name) {
    if(!ok){fprintf(stderr,"FAIL %s\n",name);return 0;}
    ++cases;printf("PASS %s\n",name);return 1;
}
int main(void) {
    Record a={ABSENT,0,0,0}, e={EMPTY,0,0,0}, p={INCOMPLETE,7,3,1}, u={UNKNOWN,7,3,1};
    Record intent={INTENT,7,3,1}, observed={OBSERVED,7,3,2};
    Record bad=observed;
    if(!check(classify(a)==HOLD_ABSENT && !production_authorized(classify(a)),"ABSENCE_NOT_AUTHORIZATION"))return 1;
    if(!check(classify(e)==HOLD_INVALID && classify(p)==HOLD_INVALID && classify(u)==HOLD_INVALID,"MALFORMED_OR_PARTIAL_HOLD"))return 1;
    if(!check(classify(intent)==HOLD_PENDING && !production_authorized(classify(intent)),"VALID_INTENT_REMAINS_PENDING"))return 1;
    if(!check(observe(intent,observed,1)==HOLD_OBSERVED && !production_authorized(HOLD_OBSERVED),"OBSERVATION_NOT_CAUSAL_AUTHORITY"))return 1;
    bad.tx=8;
    if(!check(observe(intent,bad,1)==HOLD_CONFLICT && observe(intent,observed,0)==HOLD_CONFLICT,"TRANSACTION_OR_IDENTITY_MISMATCH_HOLD"))return 1;
    bad=observed;bad.owner=4;
    if(!check(observe(intent,bad,1)==HOLD_CONFLICT,"OWNER_MISMATCH_HOLD"))return 1;
    bad=observed;bad.seq=1;
    if(!check(observe(intent,bad,1)==HOLD_INVALID && observe(observed,intent,1)==HOLD_INVALID,"REPLAY_AND_REVERSE_TRANSITION_REJECTED"))return 1;
    bad=observed;bad.seq=3;
    Record limit={INTENT,7,3,UINT32_MAX}, wrap={OBSERVED,7,3,0};
    if(!check(observe(intent,bad,1)==HOLD_INVALID && observe(limit,wrap,1)==HOLD_INVALID,"SEQUENCE_GAP_AND_WRAP_REJECTED"))return 1;
    if(!check(!production_authorized(HOLD_ABSENT)&&!production_authorized(HOLD_INVALID)&&!production_authorized(HOLD_PENDING)&&!production_authorized(HOLD_CONFLICT)&&!production_authorized(HOLD_OBSERVED),"ALL_MODEL_DECISIONS_DENY_PRODUCTION"))return 1;
    if(cases!=9)return 1;
    puts("TUR023_RUNTIME_PASS=9/9; IN_MEMORY_MODEL_ONLY; PRODUCTION_AUTHORIZATION=BLOCKED; BLUETOOTH=NOT_RUN");return 0;
}

/* SPDX-License-Identifier: MIT
 * CBMC bounded component proof of actual timer.c: 2 finite wait timers,
 * cancellation/tick near expiry and 64-bit wrap. No replacement timer code.
 */
#include "m1_timer.h"
extern unsigned nondet_uint(void);
static m1_timer_queue q;
static m1_timer_event events[2];
static unsigned fired[2],log_order[2],log_count;
static void callback(void *arg) {
 unsigned i=*(unsigned*)arg;
 __CPROVER_assert(i<2,"callback argument belongs to live event");
 __CPROVER_assert(fired[i]==0,"callback fires once");
 __CPROVER_assert(log_count<2,"at most two callbacks");
 ++fired[i];log_order[log_count++]=i;
}
int main(void) {
 unsigned i,k,ids[2]={0,1},delay[2],active[2]={1,1},expected[2]={0,0};
 uint64_t deadlines[2],now;unsigned wrap=nondet_uint();
 __CPROVER_assume(wrap<2);now=wrap?UINT64_MAX-1:0;
 m1_timer_init(&q,now);
 for(i=0;i<2;i++) {
  delay[i]=nondet_uint();__CPROVER_assume(delay[i]>=1 && delay[i]<=2);
  deadlines[i]=now+delay[i]+1;m1_timer_event_init(&events[i]);
  __CPROVER_assert(m1_timer_after(&q,&events[i],(int)delay[i],callback,&ids[i])==0,"real after inserts finite wait timer");
  __CPROVER_assert(events[i].deadline==deadlines[i],"timer deadline exactly now+delay+1");
 }
 for(k=0;k<5;k++) {
  unsigned action=nondet_uint();__CPROVER_assume(action<3);
  if(action<2) {
   __CPROVER_assert(m1_timer_cancel(&events[action])==0,"real cancel idempotent");active[action]=0;
  }else {
   unsigned expected_order[2],n=0,old_log=log_count;
   ++now;
   /* Since deadlines differ by <=1 and insertion is0 then1, choose due
      callback order using the independent relative delay then FIFO rule. */
   for(i=0;i<2;i++)if(active[i] && (int64_t)(now-deadlines[i])>=0) {
    expected_order[n++]=i;active[i]=0;++expected[i];
   }
   if(n==2 && delay[1]<delay[0]){unsigned t=expected_order[0];expected_order[0]=expected_order[1];expected_order[1]=t;}
   __CPROVER_assert(m1_timer_tick(&q)==0,"real tick succeeds");
   __CPROVER_assert(log_count==old_log+n,"exact callback count at expiry");
   for(i=0;i<n;i++)__CPROVER_assert(log_order[old_log+i]==expected_order[i],"deadline then equal-deadline FIFO order");
  }
  __CPROVER_assert(q.now==now,"time follows exactly one increment per tick including wrap");
  __CPROVER_assert(m1_timer_validate(&q)==0,"actual timer links valid after every step");
  __CPROVER_assert(q.count==active[0]+active[1],"timer queue exact active membership");
  for(i=0;i<2;i++) {
   __CPROVER_assert(fired[i]==expected[i],"canceled event never fires; due event fires exactly once");
   __CPROVER_assert((events[i].owner==&q)==(active[i]!=0),"owner cleared on expiry and cancel");
  }
 }
 return 0;
}

/* SPDX-License-Identifier: MIT
 * Bounded proof harness: actual portable firmware C, no replaced core function.
 * Two created/started tasks, one semaphore, serialized API event sequences.
 */
#include "m1_ipc.h"
#include <assert.h>
#include <stdalign.h>
#ifndef STEPS
#define STEPS 4
#endif
extern unsigned nondet_uint(void);
#define REQUIRE(e) __CPROVER_assume(e)
#define PROPERTY(e,label) __CPROVER_assert((e),(label))
static alignas(8) unsigned char arena[128], stacks[2][256];
static m1_heap heap;
static m1_task_kernel kernel;
static m1_task tasks[2];
static m1_wait_slot slots[2];
static m1_ipc ipc;
static m1_semaphore sem;
static unsigned request[2], completed[2], acquired;
static unsigned total_credit;
static int terminated[2];
static uint64_t deadline[2];
static uint32_t saved_frame[2][19];
static void check_state(void)
{
 unsigned i,j,active=0,timers=0,ready=0; m1_wait_slot *w=sem.waiters.head,*prev=0;
 PROPERTY(m1_ipc_validate(&ipc)==0,"actual IPC/task/heap/ready/timer validators pass");
 PROPERTY(sem.count<=sem.maximum,"semaphore count bounded");
 PROPERTY(total_credit==sem.count+acquired,"credit conservation: accepted signals equal count plus acquisitions");
 for(i=0;i<2;i++) {
  PROPERTY(completed[i]<=1,"each original wait completes at most once");
  if(slots[i].active) {
   ++active;PROPERTY(tasks[i].state==M1_TASK_WAIT,"active wait owns WAIT task");
   PROPERTY(slots[i].queue==&sem.waiters,"active semaphore wait linked to live object");
   PROPERTY(sem.waiters.alive,"deleted semaphore retains no waiters");
   PROPERTY(!completed[i],"completed wait cannot remain active");
   if(slots[i].timeout.owner)++timers;
   PROPERTY((slots[i].timeout.owner==&ipc.timers)==(deadline[i]!=0),"finite wait owns timer; infinite wait has no timer");
   if(deadline[i]) {
    PROPERTY(slots[i].timeout.deadline==deadline[i],"finite wait retains exact now+delay+1 timer");
    PROPERTY(ipc.timers.now<deadline[i],"no overdue active wait after serialized tick");
   }
  }else {
   PROPERTY(slots[i].timeout.owner==0,"completed or canceled wait retains no timer");
   PROPERTY(tasks[i].wait_cookie==0 && tasks[i].wait_resources==0 && tasks[i].cancel_wait==0,"completed wait retains no lifetime references");
   PROPERTY(tasks[i].state==(terminated[i]?M1_TASK_DORMANT:M1_TASK_READY),"completion wakes READY; termination yields DORMANT");
  }
  if(tasks[i].state==M1_TASK_READY)++ready;
  if(!terminated[i]) {
   const uint32_t *frame=(const uint32_t *)((unsigned char*)tasks[i].stack_base+tasks[i].stack_bytes-M1_FRAME_SIZE);
   for(j=0;j<19;j++)PROPERTY(frame[j]==saved_frame[i][j],"wake preserves every saved continuation word");
  }
 }
 PROPERTY(ipc.timers.count==timers,"timer membership matches active finite waits");
 PROPERTY(kernel.ready.count==ready,"ready queue cardinality matches task states");
 for(i=0;w;i++) {
  PROPERTY(i<2,"wait queue has at most two distinct entries");
  PROPERTY(w==&slots[0] || w==&slots[1],"wait node belongs to one original task");
  PROPERTY(w->previous==prev,"bidirectional wait links agree");
  prev=w;w=w->next;
 }
 PROPERTY(i==active && prev==sem.waiters.tail,"wait queue exact membership and tail");
 if(!sem.waiters.alive)PROPERTY(active==0 && ipc.timers.count==0,"delete drains waits and timers");
}
int main(void)
{
 unsigned i,j,step;
#ifdef CANONICAL
 unsigned attr=0;
#else
 unsigned attr=nondet_uint();
#endif
 int status;
 m1_task_spec spec={M1_TASK_USER_STACK,0x10004000,0,1,256,0};
 REQUIRE(attr<8);
 acquired=total_credit=0;for(i=0;i<2;i++){completed[i]=0;terminated[i]=0;}
 PROPERTY(m1_heap_init(&heap,arena,sizeof arena)==0,"real heap init");
 PROPERTY(m1_task_core_init(&kernel,tasks,2,&heap,0x10003000)==0,"real task pool init");
 for(i=0;i<2;i++) {
  spec.priority=attr>=4?2-i:i+1;spec.stack_buffer=stacks[i];
  PROPERTY(m1_task_core_create(&kernel,&spec)==(int)i+1,"real task create");
  PROPERTY(m1_task_core_start(&kernel,i+1,100+i,0)==0,"real task start");
 }
 PROPERTY(m1_ipc_init(&ipc,&kernel,slots,2,0)==0,"real IPC init");
 PROPERTY(m1_sem_init(&ipc,&sem,attr&3,0,3)==0,"real semaphore init");
 for(i=0;i<2;i++) {
  #ifdef CANONICAL
  unsigned delay=i?0:1;request[i]=i?1:2;
#else
  unsigned delay=nondet_uint();request[i]=nondet_uint();
#endif
  REQUIRE(request[i]>=1 && request[i]<=3);REQUIRE(delay<=2 && (i==1 || delay>=1));
  deadline[i]=delay?delay+1:0;
  PROPERTY(m1_sem_take_core(&sem,&tasks[i],request[i],delay?(int)delay:-1)==M1_IPC_BLOCKED,"real take reaches WAIT without prebuilt TCB");
  {const uint32_t *frame=(const uint32_t *)((unsigned char*)tasks[i].stack_base+tasks[i].stack_bytes-M1_FRAME_SIZE);
   for(j=0;j<19;j++)saved_frame[i][j]=frame[j];}
 }
 check_state();
 for(step=0;step<STEPS;step++) {
  unsigned event=nondet_uint(),n=nondet_uint();unsigned was[2];
  REQUIRE(event<5);REQUIRE(n>=1 && n<=2);
  for(i=0;i<2;i++)was[i]=slots[i].active;
  if(event==0) { /* signal */
   unsigned old=sem.count;status=m1_sem_give_core(&sem,n);
   PROPERTY(status==0 || status==M1_IPC_OVERFLOW || status==M1_TASK_NO_TASK,"signal returns documented status");
   if(status==0)total_credit+=n;
   else PROPERTY(sem.count==old,"rejected signal cannot alter count");
  } else if(event==1) {
   PROPERTY(m1_ipc_tick_core(&ipc)==0,"tick has no structural failure");
  } else if(event==2) {
   status=m1_wait_delete_core(&sem.waiters);
   PROPERTY(status==0 || status==M1_TASK_NO_TASK,"delete succeeds once");
  } else { /* terminate either original task: external serialized controller */
   unsigned victim=event-3;
   if(tasks[victim].state==M1_TASK_READY || tasks[victim].state==M1_TASK_WAIT) {
    PROPERTY(m1_task_core_terminate(&kernel,victim+1,0)==0,"real terminate removes ready or waiting task");
    terminated[victim]=1;
   }
  }
  for(i=0;i<2;i++)if(was[i] && !slots[i].active) {
   ++completed[i];
   PROPERTY(slots[i].result==0 || slots[i].result==M1_IPC_TIMEOUT || slots[i].result==M1_IPC_DELETED || slots[i].result==M1_IPC_RELEASED,"original wait receives exactly one allowed outcome");
   if(slots[i].result==0)acquired+=request[i];
  }
  check_state();
 }
 return 0;
}

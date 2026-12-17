/* SPDX-License-Identifier: MIT
 * Independent protocol expectations. Host policy execution, never an ARM proof.
 */
#include "m1_ipc.h"
#include <assert.h>
#include <stdalign.h>
#include <stdio.h>
#include <string.h>
#define N 6
static alignas(8) unsigned char arena[65536];
static m1_heap heap;static m1_task_kernel kernel;static m1_task tasks[N];
static m1_ipc ipc;static m1_wait_slot slots[N];static unsigned checks;
static const unsigned priorities[N]={4,2,2,1,5,3};
#define CHECK(e) do {++checks;assert(e);} while(0)
static void reset(uint64_t now)
{
 unsigned i;m1_task_spec spec={0,0x10004000,0,1,512,0};
 CHECK(m1_heap_init(&heap,arena,sizeof arena)==0);
 CHECK(m1_task_core_init(&kernel,tasks,N,&heap,0x10003000)==0);
 for(i=0;i<N;i++) {spec.priority=priorities[i];CHECK(m1_task_core_create(&kernel,&spec)==(int)i+1);CHECK(m1_task_core_start(&kernel,i+1,100+i,0)==0);}
 CHECK(m1_ipc_init(&ipc,&kernel,slots,N,now)==0);
}
static void valid(void){CHECK(m1_ipc_validate(&ipc)==0);CHECK(m1_task_core_validate(&kernel)==0);}
static void blocked(unsigned i){CHECK(tasks[i].state==M1_TASK_WAIT && slots[i].active);valid();}
static void woke(unsigned i,int result){CHECK(tasks[i].state==M1_TASK_READY && !slots[i].active && slots[i].result==result);CHECK(!tasks[i].wait_cookie && !tasks[i].cancel_wait && !tasks[i].wait_resources && !slots[i].timeout.owner);valid();}
static void sem_cases(void)
{
 m1_semaphore s;unsigned i;unsigned char frame[76];void *frame_address;
 reset(0);CHECK(m1_sem_init(&ipc,&s,0,0,5)==0);
 frame_address=(unsigned char*)tasks[0].stack_base+tasks[0].stack_bytes-76;
 memset(frame_address,0x67,sizeof frame);memcpy(frame,frame_address,sizeof frame);
 CHECK(m1_sem_take_core(&s,&tasks[0],4,1)==M1_IPC_BLOCKED);
 CHECK(m1_sem_take_core(&s,&tasks[1],2,-1)==M1_IPC_BLOCKED);
 CHECK(m1_sem_give_core(&s,2)==0 && s.count==2);blocked(0);blocked(1);
 CHECK(m1_sem_give_core(&s,4)==M1_IPC_OVERFLOW && s.count==2);blocked(1);
 CHECK(m1_ipc_tick_core(&ipc)==0);blocked(0);blocked(1);
 CHECK(m1_ipc_tick_core(&ipc)==0);woke(0,M1_IPC_TIMEOUT);woke(1,0);CHECK(s.count==0 && !s.waiters.head);
 CHECK(memcmp(frame,frame_address,sizeof frame)==0); /* Wake must not seed a fresh continuation. */
 reset(0);CHECK(m1_sem_init(&ipc,&s,0,0,5)==0);
 CHECK(m1_sem_take_core(&s,&tasks[0],4,-1)==1);CHECK(m1_sem_take_core(&s,&tasks[1],2,-1)==1);
 CHECK(m1_sem_give_core(&s,2)==0);CHECK(m1_task_core_terminate(&kernel,1,&tasks[5])==0);
 CHECK(tasks[0].state==M1_TASK_DORMANT && slots[0].result==M1_IPC_RELEASED && !slots[0].active);woke(1,0);CHECK(s.count==0);
 CHECK(m1_task_core_start(&kernel,1,9,0)==0);CHECK(m1_sem_take_core(&s,&tasks[0],1,1)==1);CHECK(m1_sem_give_core(&s,1)==0);woke(0,0);
 CHECK(m1_ipc_tick_core(&ipc)==0 && m1_ipc_tick_core(&ipc)==0);woke(0,0); /* Canceled timeout cannot wake twice. */
 reset(0);CHECK(m1_sem_init(&ipc,&s,0,0,5)==0);
 CHECK(m1_sem_take_core(&s,&tasks[0],4,-1)==1);CHECK(m1_sem_take_core(&s,&tasks[1],2,2)==1);
 CHECK(m1_sem_give_core(&s,2)==0);CHECK(m1_wait_delete_core(&s.waiters)==0);woke(0,M1_IPC_DELETED);woke(1,M1_IPC_DELETED);
 CHECK(s.count==2 && !ipc.timers.count && m1_sem_give_core(&s,1)==M1_TASK_NO_TASK);
 reset(0);CHECK(m1_sem_init(&ipc,&s,M1_SEM_BYPASS,0,5)==0);
 CHECK(m1_sem_take_core(&s,&tasks[0],4,-1)==1);CHECK(m1_sem_take_core(&s,&tasks[1],2,-1)==1);
 CHECK(m1_sem_give_core(&s,2)==0);blocked(0);woke(1,0);CHECK(s.count==0);
 CHECK(m1_sem_give_core(&s,1)==0);CHECK(m1_sem_take_core(&s,&tasks[2],1,0)==0 && s.count==0);
 reset(0);CHECK(m1_sem_init(&ipc,&s,M1_IPC_TASK_PRIORITY,0,5)==0);
 CHECK(m1_sem_take_core(&s,&tasks[0],4,-1)==1);CHECK(m1_sem_give_core(&s,2)==0);
 CHECK(m1_sem_take_core(&s,&tasks[1],1,0)==0 && s.count==1); /* Higher priority may pass a lower-priority head. */
 CHECK(m1_sem_take_core(&s,&tasks[4],1,0)==M1_IPC_TIMEOUT && s.count==1);
 CHECK(m1_sem_take_core(&s,&tasks[1],2,-1)==1);CHECK(m1_sem_take_core(&s,&tasks[2],1,-1)==1);
 CHECK(s.waiters.head==&slots[1] && slots[1].next==&slots[2] && slots[2].next==&slots[0]);
 CHECK(m1_sem_give_core(&s,1)==0);woke(1,0);blocked(2);CHECK(m1_sem_give_core(&s,1)==0);woke(2,0);blocked(0);
 CHECK(m1_sem_take_core(&s,&tasks[3],0,0)==M1_TASK_BAD_PARAMETER);
 CHECK(m1_sem_take_core(&s,&tasks[3],6,0)==M1_TASK_BAD_PARAMETER);
 CHECK(m1_sem_take_core(&s,&tasks[3],1,-2)==M1_TASK_BAD_PARAMETER);
 CHECK(m1_sem_give_core(&s,0)==M1_TASK_BAD_PARAMETER);CHECK(m1_wait_delete_core(&s.waiters)==0);
 for(i=0;i<N;i++)CHECK(!slots[i].active);
}
static void flag_cases(void)
{
 m1_event_flag f;uint32_t out[N];unsigned i;reset(0);memset(out,0x55,sizeof out);
 CHECK(m1_flag_init(&ipc,&f,M1_FLAG_MULTI,0x12)==0);
 CHECK(m1_flag_wait_core(&f,&tasks[0],0x13,0,&out[0],0)==M1_IPC_TIMEOUT && out[0]==0x55555555);
 CHECK(m1_flag_wait_core(&f,&tasks[0],3,M1_FLAG_OR,&out[0],0)==0 && out[0]==0x12 && f.pattern==0x12);
 CHECK(m1_flag_wait_core(&f,&tasks[0],2,M1_FLAG_BIT_CLEAR,&out[0],0)==0 && out[0]==0x12 && f.pattern==0x10);
 CHECK(m1_flag_clear_core(&f,0x0f)==0 && f.pattern==0);
 CHECK(m1_flag_wait_core(&f,&tasks[0],3,0,&out[0],-1)==1);
 CHECK(m1_flag_wait_core(&f,&tasks[1],1,M1_FLAG_CLEAR,&out[1],-1)==1);
 CHECK(m1_flag_wait_core(&f,&tasks[2],1,0,&out[2],1)==1);
 CHECK(m1_flag_set_core(&f,3)==0);woke(0,0);woke(1,0);blocked(2);
 CHECK(out[0]==3 && out[1]==3 && f.pattern==0);
 CHECK(m1_flag_set_core(&f,1)==0);woke(2,0);CHECK(out[2]==1);
 CHECK(m1_flag_wait_core(&f,&tasks[0],1,M1_FLAG_CLEAR|M1_FLAG_BIT_CLEAR,&out[0],0)==0 && f.pattern==0);
 CHECK(m1_flag_wait_core(&f,&tasks[0],0,0,&out[0],0)==M1_TASK_BAD_PARAMETER);
 CHECK(m1_flag_wait_core(&f,&tasks[0],1,2,&out[0],0)==M1_TASK_BAD_PARAMETER);
 CHECK(m1_flag_wait_core(&f,&tasks[0],1,0,0,0)==M1_TASK_BAD_PARAMETER);
 CHECK(m1_wait_delete_core(&f.waiters)==0);CHECK(m1_flag_set_core(&f,1)==M1_TASK_NO_TASK);
 CHECK(m1_flag_init(&ipc,&f,0,0)==0);
 CHECK(m1_flag_wait_core(&f,&tasks[0],1,0,&out[0],1)==1);
 CHECK(m1_flag_wait_core(&f,&tasks[1],2,0,&out[1],0)==M1_IPC_MULTIWAIT);
 CHECK(m1_ipc_tick_core(&ipc)==0 && m1_ipc_tick_core(&ipc)==0);woke(0,M1_IPC_TIMEOUT);
 CHECK(m1_flag_wait_core(&f,&tasks[1],2,0,&out[1],1)==1);CHECK(m1_wait_delete_core(&f.waiters)==0);woke(1,M1_IPC_DELETED);
 CHECK(m1_flag_init(&ipc,&f,M1_FLAG_MULTI|M1_IPC_TASK_PRIORITY,0)==0);
 for(i=0;i<3;i++)CHECK(m1_flag_wait_core(&f,&tasks[i],1,M1_FLAG_CLEAR,&out[i],-1)==1);
 CHECK(m1_flag_set_core(&f,1)==0);woke(1,0);blocked(2);blocked(0);
 CHECK(m1_flag_set_core(&f,1)==0);woke(2,0);blocked(0);CHECK(m1_wait_delete_core(&f.waiters)==0);woke(0,M1_IPC_DELETED);
}
static void mail_cases(void)
{
 m1_mailbox m,other;m1_message a,b,c,*out[N];reset(0);memset(out,0,sizeof out);
 CHECK(m1_mailbox_init(&ipc,&m,0)==0);CHECK(m1_mailbox_init(&ipc,&other,0)==0);
 m1_message_init(&a,3,(void*)1);m1_message_init(&b,1,(void*)2);m1_message_init(&c,1,(void*)3);
 CHECK(m1_mail_send_core(&m,&a)==0);CHECK(m1_mail_send_core(&m,&b)==0);
 CHECK(m1_mail_send_core(&m,&a)==M1_TASK_BAD_PARAMETER && m1_mail_send_core(&other,&a)==M1_TASK_BAD_PARAMETER);
 CHECK(m1_mail_receive_core(&m,&tasks[0],&out[0],0)==0 && out[0]==&a && !a.owner && !a.next);
 CHECK(m1_mail_receive_core(&m,&tasks[0],&out[0],0)==0 && out[0]==&b && !m.head && !m.tail);
 CHECK(m1_mail_receive_core(&m,&tasks[0],&out[0],0)==M1_IPC_TIMEOUT);
 CHECK(m1_mail_receive_core(&m,&tasks[0],&out[0],1)==1);a.next=&c;
 CHECK(m1_mail_send_core(&m,&a)==0);woke(0,0);CHECK(out[0]==&a && !a.owner && !a.next);
 CHECK(m1_ipc_tick_core(&ipc)==0 && m1_ipc_tick_core(&ipc)==0);woke(0,0);
 CHECK(m1_mail_send_core(&m,&a)==0);CHECK(m1_wait_delete_core(&m.waiters)==0);CHECK(!a.owner && !a.next);
 CHECK(m1_mailbox_init(&ipc,&m,M1_MAIL_PRIORITY)==0);
 CHECK(m1_mail_send_core(&m,&a)==0 && m1_mail_send_core(&m,&b)==0 && m1_mail_send_core(&m,&c)==0);
 CHECK(m1_mail_receive_core(&m,&tasks[0],&out[0],0)==0 && out[0]==&b);
 CHECK(m1_mail_receive_core(&m,&tasks[0],&out[0],0)==0 && out[0]==&c);
 CHECK(m1_mail_receive_core(&m,&tasks[0],&out[0],0)==0 && out[0]==&a);
 a.priority=0;CHECK(m1_mail_send_core(&m,&a)==M1_TASK_BAD_PARAMETER);a.priority=3;
 CHECK(m1_mail_receive_core(&m,&tasks[0],&out[0],3)==1);
 CHECK(m1_task_core_terminate(&kernel,1,&tasks[5])==0 && !slots[0].active && !ipc.timers.count);
 CHECK(m1_task_core_start(&kernel,1,123,0)==0);CHECK(m1_mail_receive_core(&m,&tasks[0],&out[0],1)==1);
 CHECK(m1_wait_delete_core(&m.waiters)==0);woke(0,M1_IPC_DELETED);
 CHECK(m1_mailbox_init(&ipc,&m,M1_IPC_TASK_PRIORITY)==0);
 CHECK(m1_mail_receive_core(&m,&tasks[0],&out[0],-1)==1);CHECK(m1_mail_receive_core(&m,&tasks[1],&out[1],-1)==1);
 CHECK(m1_mail_send_core(&m,&a)==0);woke(1,0);blocked(0);CHECK(out[1]==&a);
 CHECK(m1_wait_delete_core(&m.waiters)==0);woke(0,M1_IPC_DELETED);
}
static void flag_truth_table(void)
{
 static const uint32_t modes[]={0,1,0x10,0x11,0x20,0x21,0x30,0x31};
 m1_event_flag f;unsigned mi,pattern,bits;reset(0);
 for(mi=0;mi<sizeof modes/sizeof modes[0];mi++)for(pattern=0;pattern<16;pattern++)for(bits=1;bits<16;bits++) {
  uint32_t mode=modes[mi],out=0xaaaaaaaa,expected=pattern;
  int matched=(mode&1)?(pattern&bits)!=0:(pattern&bits)==bits;
  int result;CHECK(m1_flag_init(&ipc,&f,M1_FLAG_MULTI,pattern)==0);
  result=m1_flag_wait_core(&f,&tasks[0],bits,mode,&out,0);
  if(matched){if(mode&0x20)expected&=~bits;if(mode&0x10)expected=0;}
  CHECK(result==(matched?0:M1_IPC_TIMEOUT));CHECK(out==(matched?pattern:0xaaaaaaaa));
  CHECK(f.pattern==expected && !slots[0].active);
 }
 valid();
}
static void delay_cases(void)
{
 reset(UINT64_MAX-1);CHECK(m1_delay_core(&ipc,&tasks[0],0)==1);CHECK(m1_delay_core(&ipc,&tasks[1],1)==1);
 CHECK(m1_ipc_tick_core(&ipc)==0 && ipc.timers.now==UINT64_MAX);woke(0,0);blocked(1);
 CHECK(m1_ipc_tick_core(&ipc)==0 && ipc.timers.now==0);woke(1,0);
 CHECK(m1_delay_core(&ipc,&tasks[0],-1)==M1_TASK_BAD_PARAMETER);
 CHECK(m1_delay_core(&ipc,&tasks[0],3)==1);CHECK(m1_task_core_terminate(&kernel,1,&tasks[5])==0);
 CHECK(!slots[0].active && !ipc.timers.count && !tasks[0].wait_cookie);
 CHECK(m1_task_core_start(&kernel,1,321,0)==0);CHECK(m1_delay_core(&ipc,&tasks[0],0)==1);
 CHECK(m1_ipc_tick_core(&ipc)==0);woke(0,0);
 tasks[0].held_mutexes=1;CHECK(m1_delay_core(&ipc,&tasks[0],0)==M1_TASK_UNSUPPORTED);tasks[0].held_mutexes=0;
 tasks[0].kernel_lock=1;CHECK(m1_delay_core(&ipc,&tasks[0],0)==M1_TASK_UNSUPPORTED);tasks[0].kernel_lock=0;valid();
}
int main(void)
{
 sem_cases();flag_cases();mail_cases();flag_truth_table();delay_cases();
 printf("{\"status\":\"passed\",\"protocol_assertions\":%u,\"flag_poll_truth_table_cases\":1920,\"semaphore_head_cleanup\":true,\"continuation_frame_preserved\":true,\"flags_and_mailboxes\":true,\"cancel_delete_reuse\":true,\"wrap64\":true,\"scope\":\"native C core, not CPU context switching\"}\n",checks);
 return 0;
}

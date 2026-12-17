/* SPDX-License-Identifier: MIT
 * Synthetic executable tasks: real blocking/resume, never camera application.
 */
#include "m1_ipc.h"
#include "m1_irq.h"
m1_task_kernel ipc_kernel;m1_task ipc_tasks[6];m1_heap ipc_heap;
m1_ipc ipc_context;m1_wait_slot ipc_slots[6];
m1_semaphore ipc_sem;m1_event_flag ipc_flag,ipc_deleted_flag;m1_mailbox ipc_mail;
m1_message ipc_messages[5];m1_timer_event ipc_periodic,ipc_cancelled;
volatile uint32_t ipc_events[64],ipc_event_count,ipc_failure,ipc_irq_count,ipc_periodic_count,ipc_cancelled_count;
volatile uint32_t ipc_periodic_times[3];
const uint32_t ipc_layout[]={sizeof(m1_task),offsetof(m1_task,stack_base),offsetof(m1_task,stack_bytes),
 offsetof(m1_task,state),offsetof(m1_task,owns_stack),offsetof(m1_task,id),sizeof(m1_wait_slot),offsetof(m1_wait_slot,active)};
extern void ipc_task_b(uint32_t,uint32_t);
extern void ipc_irq_window(void);
extern _Noreturn void ipc_done(void);
void ipc_require(int yes,uint32_t code){if(!yes){ipc_failure=code;ipc_done();}}
void ipc_record(uint32_t n){ipc_require(ipc_event_count<64,1);ipc_events[ipc_event_count++]=n;}
static void cancelled(void *p){(void)p;++ipc_cancelled_count;}
static void periodic(void *p)
{
    (void)p;ipc_require(m1_irq_depth==1,90);
    ipc_periodic_times[ipc_periodic_count]=(uint32_t)ipc_context.timers.now;
    ++ipc_periodic_count;
    if(ipc_periodic_count==1)ipc_require(m1_timer_cancel(&ipc_cancelled)==0,91);
    if(ipc_periodic_count<3)ipc_require(m1_timer_after(&ipc_context.timers,&ipc_periodic,0,periodic,0)==0,92);
}
void ipc_tick_handler(uint32_t index,uint32_t *status)
{
    ipc_require(index==4 && (*status&0x1f)==0x13 && m1_irq_depth==1,80);
    ipc_require(m1_sem_wait(&ipc_sem,1,0)==M1_TASK_BAD_CONTEXT,81);
    ipc_require(m1_ipc_tick(&ipc_context)==0,82);++ipc_irq_count;
}
static void victim(uint32_t arg,uint32_t info)
{
    (void)arg;(void)info;ipc_record(60);
    (void)m1_sem_wait(&ipc_sem,3,-1);ipc_require(0,999);
}
static void task_a(uint32_t arg,uint32_t info)
{
    uint32_t pattern=0;int id;m1_message *message=0;
    m1_task_spec spec={0,(uint32_t)(uintptr_t)victim,0,1,8192,0};
    ipc_require(arg==0x1111 && info==0xa1,10);ipc_record(10);
    ipc_require(m1_sem_wait(&ipc_sem,3,1)==M1_IPC_TIMEOUT,11);ipc_record(11);
    ipc_require(ipc_context.timers.now==2 && ipc_tasks[1].state==M1_TASK_READY && ipc_sem.count==0,12);
    ipc_require(m1_flag_wait(&ipc_flag,3,M1_FLAG_BIT_CLEAR,&pattern,10)==0 && pattern==3 && ipc_flag.pattern==0,13);ipc_record(12);
    ipc_require(m1_mail_receive(&ipc_mail,&message,0)==0 && message==&ipc_messages[0],14);ipc_record(13);
    ipc_require(m1_mail_receive(&ipc_mail,&message,-1)==0 && message==&ipc_messages[1],15);ipc_record(14);
    ipc_require(m1_task_delay(&ipc_context,0)==0 && ipc_context.timers.now==3,16);ipc_record(15);
    id=m1_task_create(&spec);ipc_require(id==4 && m1_task_start((uint32_t)id,0)==0,17);
    ipc_require(m1_task_yield()==0 && ipc_tasks[3].state==M1_TASK_WAIT,18);
    ipc_require(m1_task_terminate((uint32_t)id)==0 && !ipc_slots[3].active && ipc_slots[3].timeout.owner==0,19);
    ipc_require(m1_task_delete((uint32_t)id)==0,20);ipc_record(16);
    ipc_require(m1_flag_wait(&ipc_deleted_flag,1,0,&pattern,-1)==M1_IPC_DELETED,21);ipc_record(17);
    ipc_require(m1_sem_wait(&ipc_sem,1,0)==M1_IPC_TIMEOUT,22);
    ipc_require(m1_mail_send(&ipc_mail,&ipc_messages[2])==0 && m1_mail_send(&ipc_mail,&ipc_messages[3])==0 && m1_mail_send(&ipc_mail,&ipc_messages[4])==0,23);
    ipc_require(m1_mail_send(&ipc_mail,&ipc_messages[3])==M1_TASK_BAD_PARAMETER,24);
    ipc_require(m1_mail_receive(&ipc_mail,&message,0)==0 && message==&ipc_messages[3],25);
    ipc_require(m1_mail_receive(&ipc_mail,&message,0)==0 && message==&ipc_messages[4],26);
    ipc_require(m1_mail_receive(&ipc_mail,&message,0)==0 && message==&ipc_messages[2],27);
    ipc_require(m1_flag_set(&ipc_flag,0xf)==0 && m1_flag_clear(&ipc_flag,5)==0 && ipc_flag.pattern==5,28);
    ipc_record(18); /* Normal return must follow own task-exit trampoline. */
}
static void controller(uint32_t arg,uint32_t info)
{
    unsigned i;m1_heap_stats stats;(void)arg;(void)info;ipc_record(30);
    ipc_require(m1_sem_signal(&ipc_sem,1)==0 && ipc_sem.count==1 && ipc_tasks[0].state==M1_TASK_WAIT && ipc_tasks[1].state==M1_TASK_WAIT,30);
    for(i=1;i<=7;i++) {
        ipc_irq_window();
        ipc_require(ipc_context.timers.now==i && ipc_irq_count==i,31);
        if(i==2)ipc_record(31);
        if(i==3){ipc_record(32);ipc_require(m1_wait_delete(&ipc_deleted_flag.waiters)==0,32);ipc_record(33);}
        if(i==5)ipc_record(34);
    }
    ipc_require(ipc_tasks[0].state==M1_TASK_DORMANT && ipc_tasks[1].state==M1_TASK_DORMANT,33);
    ipc_require(m1_task_delete(1)==0 && m1_task_delete(2)==0,34);
    ipc_require(ipc_periodic_count==3 && ipc_cancelled_count==0 && ipc_periodic_times[0]==1 && ipc_periodic_times[1]==2 && ipc_periodic_times[2]==3,35);
    ipc_require(m1_ipc_validate(&ipc_context)==0 && ipc_context.timers.count==0 && ipc_context.fault==0,36);
    ipc_require(m1_heap_get_stats(&ipc_heap,&stats)==0 && stats.allocated_blocks==0 && stats.free_blocks==1,37);
    ipc_record(35);ipc_done();
}
_Noreturn void ipc_boot(void)
{
    unsigned i;
    m1_task_spec s={0,(uint32_t)(uintptr_t)task_a,0xa1,1,8192,0};
    m1_irq_binding binding={1,(uint32_t)(uintptr_t)ipc_tick_handler};
    ipc_require(m1_heap_init(&ipc_heap,(void*)0xc1600000,0x80000)==0,2);
    ipc_require(m1_task_runtime_init(&ipc_kernel,ipc_tasks,6,&ipc_heap,(void*)0xc16c0000,8192)==0,3);
    ipc_require(m1_ipc_init(&ipc_context,&ipc_kernel,ipc_slots,6,0)==0,4);
    ipc_require(m1_sem_init(&ipc_context,&ipc_sem,0,0,3)==0 && m1_flag_init(&ipc_context,&ipc_flag,8,0)==0 && m1_flag_init(&ipc_context,&ipc_deleted_flag,0,0)==0 && m1_mailbox_init(&ipc_context,&ipc_mail,2)==0,5);
    for(i=0;i<5;i++)m1_message_init(&ipc_messages[i],i<3?3:1,(void*)(uintptr_t)(0xab00+i));
    m1_timer_event_init(&ipc_periodic);m1_timer_event_init(&ipc_cancelled);
    ipc_require(m1_timer_after(&ipc_context.timers,&ipc_periodic,0,periodic,0)==0 && m1_timer_after(&ipc_context.timers,&ipc_cancelled,1,cancelled,0)==0,6);
    ipc_require(m1_task_create(&s)==1,7);s.entry=(uint32_t)(uintptr_t)ipc_task_b;s.exinf=0xb2;s.priority=2;
    ipc_require(m1_task_create(&s)==2,8);s.entry=(uint32_t)(uintptr_t)controller;s.priority=4;s.attributes=M1_TASK_USER_STACK;s.stack_buffer=(void*)0xc16e0000;
    ipc_require(m1_task_create(&s)==3,9);
    ipc_require(m1_task_start(1,0x1111)==0 && m1_task_start(2,0x2222)==0 && m1_task_start(3,0)==0 && m1_irq_bind(4,&binding)==0,38);
    m1_task_run();
}
_Noreturn void m1_kernel_entry(void){ipc_boot();}

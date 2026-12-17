/* SPDX-License-Identifier: MIT
 * Supplied synthetic application. Every kernel call executes original ARM.
 * Not camera application code, not a deployable image.
 */
#include <stdint.h>
#ifdef SEM_OWN
#include "m1_ipc.h"
#include "m1_irq.h"
#endif
typedef struct {uint32_t exinf,attr,entry,priority,bytes,name[2],buffer;} create_packet;
volatile uint32_t sem_trace[96],sem_trace_count,sem_failure,sem_scenario,sem_result_a,sem_result_b,sem_restarted;
extern void sem_irq_window(void);
extern _Noreturn void sem_done(void);
#ifdef SEM_OWN
m1_task_kernel sem_own_kernel;m1_task sem_own_tasks[3];m1_heap sem_own_heap;
m1_ipc sem_own_ipc;m1_wait_slot sem_own_slots[3];m1_semaphore sem_own_object;
const uint32_t sem_own_layout[]={sizeof(m1_task),offsetof(m1_task,state),offsetof(m1_task,stack_base),offsetof(m1_task,stack_bytes),
 offsetof(m1_task,id),sizeof(m1_wait_slot),offsetof(m1_wait_slot,active),offsetof(m1_semaphore,count),
 offsetof(m1_timer_queue,now),offsetof(m1_timer_queue,count),offsetof(m1_ipc,timers)};
static int create_task(const create_packet *p)
{
    m1_task_spec spec={p->attr,p->entry,p->exinf,p->priority,p->bytes,(void*)(uintptr_t)p->buffer};
    return m1_task_create(&spec);
}
#define start_task m1_task_start
#define terminate_task m1_task_terminate
static int wait_sem(uint32_t id,uint32_t count,int32_t timeout){return id==1?m1_sem_wait(&sem_own_object,count,timeout):M1_TASK_BAD_ID;}
static int give_sem(uint32_t id,uint32_t count){return id==1?m1_sem_signal(&sem_own_object,count):M1_TASK_BAD_ID;}
static int delete_sem(uint32_t id){return id==1?m1_wait_delete(&sem_own_object.waiters):M1_TASK_BAD_ID;}
#define exit_task m1_task_exit
static void sem_own_tick(uint32_t index,uint32_t *status);
#else
static int (*const create_task)(const create_packet*)=(void*)0x2eac;
static int (*const start_task)(uint32_t,uint32_t)=(void*)0x312c;
static int (*const terminate_task)(uint32_t)=(void*)0x33e0;
static int (*const wait_sem)(uint32_t,uint32_t,int32_t)=(void*)0x198eec;
static int (*const give_sem)(uint32_t,uint32_t)=(void*)0x198d64;
static int (*const delete_sem)(uint32_t)=(void*)0x198cb8;
static void (*const exit_task)(void)=(void*)0x32a0;
#endif
void sem_assert(int good,uint32_t code){if(!good){sem_failure=code;sem_done();}}
void sem_record(uint32_t event){sem_assert(sem_trace_count<96,1);sem_trace[sem_trace_count++]=event;}
static void task_a(uint32_t arg,uint32_t exinf)
{
    int result;sem_assert(exinf==0xa1,10);
    if(arg==0xaaaa){sem_restarted=1;sem_record(14);exit_task();}
    sem_assert(arg==0x1111,11);sem_record(10);
    result=wait_sem(1,2,1);sem_result_a=(uint32_t)result;sem_record(11);
    sem_assert(result==(sem_scenario==2?-51:sem_scenario==1||sem_scenario==4?-50:0),12);
    exit_task();
}
static void task_b(uint32_t arg,uint32_t exinf)
{
    int result;sem_assert(arg==0x2222 && exinf==0xb2,20);sem_record(20);
    result=wait_sem(1,1,-1);sem_result_b=(uint32_t)result;sem_record(21);
    sem_assert(result==(sem_scenario==2?-51:0),21);exit_task();
}
static void controller(uint32_t arg,uint32_t exinf)
{
    (void)arg;sem_assert(exinf==0xc3,30);sem_record(30);
    sem_assert(give_sem(1,1)==0,31);sem_record(31);
    if(sem_scenario==0){sem_assert(give_sem(1,2)==0,32);sem_record(32);}
    else if(sem_scenario==2){sem_assert(delete_sem(1)==0,33);sem_record(33);}
    else if(sem_scenario==3){
        sem_assert(terminate_task(1)==0,34);sem_record(34);
        sem_assert(start_task(1,0xaaaa)==0 && sem_restarted==1,35);sem_record(35);
        /* Advance beyond the abandoned wait's deadline after restart/exit. */
        sem_irq_window();sem_record(42);sem_irq_window();sem_record(43);
    }else{
        sem_irq_window();sem_record(40);
        if(sem_scenario==5)sem_assert(give_sem(1,2)==0,36);
        sem_irq_window();sem_record(41);
        if(sem_scenario==4)sem_assert(give_sem(1,2)==0,37);
    }
    sem_record(50);sem_done();
}
_Noreturn void sem_boot(void)
{
    create_packet p={0xa1,0x20,(uint32_t)(uintptr_t)task_a,1,8192,{0,0},0xc1600000};
#ifdef SEM_OWN
    m1_irq_binding binding={1,(uint32_t)(uintptr_t)sem_own_tick};
    sem_assert(m1_heap_init(&sem_own_heap,(void*)0xc1620000,0x40000)==0,2);
    sem_assert(m1_task_runtime_init(&sem_own_kernel,sem_own_tasks,3,&sem_own_heap,(void*)0xc16c0000,8192)==0,3);
    sem_assert(m1_ipc_init(&sem_own_ipc,&sem_own_kernel,sem_own_slots,3,0)==0,4);
    sem_assert(m1_sem_init(&sem_own_ipc,&sem_own_object,0,0,3)==0,5);
    sem_assert(m1_irq_bind(4,&binding)==0,6);
#else
    uint32_t object[4]={0,0,0,3};uint32_t binding[2]={1,0x5490};
    sem_assert(((int(*)(void))0x3894)()==0,2);
    sem_assert(((int(*)(void))0x198b78)()==0,3);
    sem_assert(((int(*)(uint32_t*))0x198bbc)(object)==1,4);
    /* Pure binding helpers and actual timer initializer; MMIO is synthetic. */
    ((void(*)(uint32_t))0x5ae8)(0xc14de47c);
    sem_assert(((int(*)(void))0x54ec)()==0,15);
    sem_assert(((int(*)(void))0x4074)()==0,5);
    sem_assert(((int(*)(uint32_t,uint32_t*))0x51c8)(4,binding)==0,6);
#endif
    sem_assert(create_task(&p)==1,7);p.exinf=0xb2;p.entry=(uint32_t)(uintptr_t)task_b;p.priority=2;p.buffer=0xc1604000;
    sem_assert(create_task(&p)==2,8);p.exinf=0xc3;p.entry=(uint32_t)(uintptr_t)controller;p.priority=3;p.buffer=0xc1608000;
    sem_assert(create_task(&p)==3,9);
    sem_assert(start_task(1,0x1111)==0 && start_task(2,0x2222)==0 && start_task(3,0)==0,13);
#ifdef SEM_OWN
    m1_task_run();
#else
    ((void(*)(void))0x4df4)();sem_assert(0,999);sem_done();
#endif
}
#ifdef SEM_OWN
static void sem_own_tick(uint32_t index,uint32_t *status)
{
    sem_assert(index==4 && (*status&0x1f)==0x13 && m1_irq_depth==1,80);
    sem_assert(m1_ipc_tick(&sem_own_ipc)==0,81);
}
_Noreturn void m1_kernel_entry(void){sem_boot();}
#endif

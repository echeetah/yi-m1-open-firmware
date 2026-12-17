/* SPDX-License-Identifier: MIT
 * Local proof of actual semaphore arithmetic on a freshly created empty queue.
 * This is a projection under context_valid's prerequisites, not a whole-kernel
 * initialization or a substitute for wait/cleanup bounded execution.
 */
#include "m1_ipc.h"
extern uint32_t nondet_u32(void);
int main(void)
{
    m1_task_kernel kernel={0};m1_wait_slot slot={0};m1_ipc ipc={0};m1_semaphore sem;
    uint32_t maximum=nondet_u32(),initial=nondet_u32(),n=nondet_u32(),attr=nondet_u32();
    int result;
    __CPROVER_assume(maximum>0 && maximum<=INT32_MAX && initial<=maximum && attr<4);
    kernel.count=1;ipc.kernel=&kernel;ipc.slots=&slot;ipc.count=1;
    __CPROVER_assert(m1_sem_init(&ipc,&sem,attr,initial,maximum)==0,"real initializer produces empty live semaphore");
    result=m1_sem_give_core(&sem,n);
    if(n==0 || n>INT32_MAX) {
        __CPROVER_assert(result==M1_TASK_BAD_PARAMETER && sem.count==initial,"invalid count rejected without mutation");
    }else if(n>maximum-initial) {
        __CPROVER_assert(result==M1_IPC_OVERFLOW && sem.count==initial,"overflow rejected before credit mutation");
    }else {
        __CPROVER_assert(result==0 && sem.count==initial+n,"accepted count conserves credits");
        __CPROVER_assert(sem.count<=maximum,"accepted count remains bounded");
    }
    __CPROVER_assert(sem.waiters.head==0 && sem.waiters.tail==0,"empty queue remains empty");
    return 0;
}

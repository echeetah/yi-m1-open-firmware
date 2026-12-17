/* SPDX-License-Identifier: MIT
 * Actual SVC blocking calls and IRQ-safe wake publication. No function skips.
 */
#include "m1_ipc.h"
#include "m1_irq.h"
#include "m1_runtime_internal.h"
static int runtime_context(const m1_ipc *c)
{return c && c->kernel==m1_task_active_kernel && !c->fault;}
static int can_wait(const m1_ipc *c,uint32_t old)
{
    return runtime_context(c) && m1_runtime_task_context() && (old&0xc0)==0 &&
           m1_dispatch_disabled==0 && m1_runtime_current()!=0;
}
static int finish_wait(m1_ipc *c,m1_task *task,int result,uint32_t old)
{
    m1_wait_slot *slot=result==M1_IPC_BLOCKED?&c->slots[task->id-1]:0;
    m1_runtime_leave(old);
    return slot?slot->result:result;
}
int m1_sem_wait(m1_semaphore *s,uint32_t count,int32_t timeout)
{
    uint32_t old=m1_irq_save();m1_task *t=m1_runtime_current();
    m1_ipc *c=s?s->waiters.context:0;
    int r=can_wait(c,old)?m1_sem_take_core(s,t,count,timeout):M1_TASK_BAD_CONTEXT;
    return finish_wait(c,t,r,old);
}
int m1_flag_wait(m1_event_flag *f,uint32_t bits,uint32_t mode,uint32_t *out,int32_t timeout)
{
    uint32_t old=m1_irq_save();m1_task *t=m1_runtime_current();m1_ipc *c=f?f->waiters.context:0;
    int r=can_wait(c,old)?m1_flag_wait_core(f,t,bits,mode,out,timeout):M1_TASK_BAD_CONTEXT;
    return finish_wait(c,t,r,old);
}
int m1_mail_receive(m1_mailbox *m,m1_message **out,int32_t timeout)
{
    uint32_t old=m1_irq_save();m1_task *t=m1_runtime_current();m1_ipc *c=m?m->waiters.context:0;
    int r=can_wait(c,old)?m1_mail_receive_core(m,t,out,timeout):M1_TASK_BAD_CONTEXT;
    return finish_wait(c,t,r,old);
}
int m1_task_delay(m1_ipc *c,int32_t delay)
{
    uint32_t old=m1_irq_save();m1_task *t=m1_runtime_current();
    int r=can_wait(c,old)?m1_delay_core(c,t,delay):M1_TASK_BAD_CONTEXT;
    return finish_wait(c,t,r,old);
}
#define WAKE_WRAPPER(name,type,argument,call) \
int name(type *object,argument) { \
 uint32_t old=m1_irq_save();m1_ipc *c=object?object->waiters.context:0; \
 int r=runtime_context(c)?(call):M1_TASK_BAD_CONTEXT; \
 m1_runtime_leave(old);return r; }
WAKE_WRAPPER(m1_sem_signal,m1_semaphore,uint32_t count,m1_sem_give_core(object,count))
WAKE_WRAPPER(m1_flag_set,m1_event_flag,uint32_t bits,m1_flag_set_core(object,bits))
WAKE_WRAPPER(m1_flag_clear,m1_event_flag,uint32_t retain_mask,m1_flag_clear_core(object,retain_mask))
WAKE_WRAPPER(m1_mail_send,m1_mailbox,m1_message *message,m1_mail_send_core(object,message))
int m1_wait_delete(m1_wait_queue *q)
{
    uint32_t old=m1_irq_save();int r=runtime_context(q?q->context:0)?m1_wait_delete_core(q):M1_TASK_BAD_CONTEXT;
    m1_runtime_leave(old);return r;
}
int m1_ipc_tick(m1_ipc *c)
{
    uint32_t old=m1_irq_save();int r=runtime_context(c)?m1_ipc_tick_core(c):M1_TASK_BAD_CONTEXT;
    m1_runtime_leave(old);return r;
}

/* SPDX-License-Identifier: MIT
 * Own wait queues, semaphores, flags and intrusive messages. Caller serializes.
 */
#include "m1_ipc.h"
enum {SEM=1,FLAG=2,MAIL=3};
static int rescan_semaphore(m1_semaphore *s);
static int context_valid(const m1_ipc *c)
{
    return c && c->kernel && c->slots && c->count==c->kernel->count &&
           c->count>0 && c->count<=M1_TASK_LIMIT && !c->fault;
}
static int queue_valid(const m1_wait_queue *q,unsigned type)
{
    return q && q->alive && q->type==type && context_valid(q->context);
}
static m1_wait_slot *slot_for(m1_ipc *c,m1_task *t)
{
    size_t i;if(!context_valid(c) || !t)return 0;
    for(i=0;i<c->count;i++)if(t==&c->kernel->tasks[i])return &c->slots[i];
    return 0;
}
static void unlink_slot(m1_wait_slot *s)
{
    m1_wait_queue *q=s->queue;
    if(q) {
        if(s->previous)s->previous->next=s->next;else q->head=s->next;
        if(s->next)s->next->previous=s->previous;else q->tail=s->previous;
    }
    s->next=s->previous=0;s->queue=0;
}
static int detach(m1_wait_slot *s,int result,int wake)
{
    int status;m1_wait_queue *q=s?s->queue:0;
    if(!s || !s->active || !s->task || s->task->state!=M1_TASK_WAIT)return M1_TASK_CORRUPT;
    status=m1_timer_cancel(&s->timeout);if(status!=0)return M1_TASK_CORRUPT;
    unlink_slot(s);s->active=0;s->result=result;s->output=0;
    s->task->wait_resources=0;s->task->wait_cookie=0;s->task->cancel_wait=0;
    if(wake) {
        status=m1_task_core_wake(s->context->kernel,s->task);
        if(status!=0)s->context->fault=status;
        if(status!=0)return status;
    }
    if(q && q->alive && q->type==SEM && (result!=0 || !wake) && !(q->attributes&M1_SEM_BYPASS))
        return rescan_semaphore((m1_semaphore*)q);
    return 0;
}
static int cancel_task(m1_task *task)
{
    m1_wait_slot *s=task?task->wait_cookie:0;
    if(!s || s->task!=task)return M1_TASK_CORRUPT;
    return detach(s,M1_IPC_RELEASED,0);
}
static void expire(void *argument)
{
    m1_wait_slot *s=argument;
    int result=s->queue?M1_IPC_TIMEOUT:0;
    int status=detach(s,result,1);if(status!=0)s->context->fault=status;
}
static int block(m1_ipc *c,m1_wait_queue *q,m1_task *t,int32_t timeout,uint32_t request,uint32_t mode,void *out)
{
    m1_wait_slot *s=slot_for(c,t),*before=0;int status;
    if(timeout < -1)return M1_TASK_BAD_PARAMETER;
    if(!s || t->state!=M1_TASK_READY || s->active || t->wait_resources || t->wait_cookie || t->cancel_wait)
        return M1_TASK_BAD_CONTEXT;
    if(t->held_mutexes || t->kernel_lock)return M1_TASK_UNSUPPORTED;
    if(m1_ipc_validate(c)!=0)return M1_TASK_CORRUPT;
    status=m1_timer_after(&c->timers,&s->timeout,timeout,expire,s);
    if(status!=0)return M1_TASK_CORRUPT;
    status=m1_task_core_wait(c->kernel,t);
    if(status!=0){(void)m1_timer_cancel(&s->timeout);return status;}
    s->queue=q;s->request=request;s->mode=mode;s->output=out;s->result=M1_IPC_BLOCKED;s->active=1;
    t->wait_cookie=s;t->wait_resources=1;t->cancel_wait=cancel_task;
    if(q) {
        if(q->attributes&M1_IPC_TASK_PRIORITY) {
            for(before=q->head;before && before->task->initial_priority<=t->initial_priority;before=before->next){}
        }
        s->next=before;s->previous=before?before->previous:q->tail;
        if(s->previous)s->previous->next=s;else q->head=s;
        if(before)before->previous=s;else q->tail=s;
    }
    return M1_IPC_BLOCKED;
}
static void queue_init(m1_ipc *c,m1_wait_queue *q,uint32_t attr,unsigned type)
{q->context=c;q->head=q->tail=0;q->attributes=attr;q->type=type;q->alive=1;}
int m1_ipc_init(m1_ipc *c,m1_task_kernel *k,m1_wait_slot *slots,size_t count,uint64_t now)
{
    size_t i;
    if(!c || !k || !slots || count!=k->count || count==0 || count>M1_TASK_LIMIT)return M1_TASK_BAD_PARAMETER;
    if(m1_task_core_validate(k)!=0)return M1_TASK_CORRUPT;
    for(i=0;i<count;i++)if(k->tasks[i].wait_resources || k->tasks[i].wait_cookie || k->tasks[i].cancel_wait)return M1_TASK_BAD_STATE;
    c->kernel=k;c->slots=slots;c->count=count;c->fault=0;m1_timer_init(&c->timers,now);
    for(i=0;i<count;i++) {
        m1_wait_slot *s=&slots[i];s->context=c;s->task=&k->tasks[i];s->next=s->previous=0;
        s->queue=0;s->request=s->mode=0;s->output=0;s->active=0;s->result=0;m1_timer_event_init(&s->timeout);
    }
    return 0;
}
int m1_sem_init(m1_ipc *c,m1_semaphore *s,uint32_t attr,uint32_t count,uint32_t max)
{
    if(!context_valid(c) || !s || !max || max>INT32_MAX || count>max)return M1_TASK_BAD_PARAMETER;
    if(attr&~3u)return M1_TASK_BAD_ATTRIBUTE;
    queue_init(c,&s->waiters,attr,SEM);s->count=count;s->maximum=max;return 0;
}
int m1_flag_init(m1_ipc *c,m1_event_flag *f,uint32_t attr,uint32_t pattern)
{
    if(!context_valid(c) || !f)return M1_TASK_BAD_PARAMETER;
    if(attr&~9u)return M1_TASK_BAD_ATTRIBUTE;
    queue_init(c,&f->waiters,attr,FLAG);f->pattern=pattern;return 0;
}
int m1_mailbox_init(m1_ipc *c,m1_mailbox *m,uint32_t attr)
{
    if(!context_valid(c) || !m)return M1_TASK_BAD_PARAMETER;
    if(attr&~3u)return M1_TASK_BAD_ATTRIBUTE;
    queue_init(c,&m->waiters,attr,MAIL);m->head=m->tail=0;return 0;
}
void m1_message_init(m1_message *m,int32_t priority,void *payload)
{m->next=0;m->priority=priority;m->payload=payload;m->owner=0;}
int m1_sem_take_core(m1_semaphore *s,m1_task *t,uint32_t count,int32_t timeout)
{
    if(!s || !queue_valid(&s->waiters,SEM))return M1_TASK_NO_TASK;
    if(!count || count>s->maximum || timeout < -1)return M1_TASK_BAD_PARAMETER;
    if(!s->waiters.head || (s->waiters.attributes&M1_SEM_BYPASS) ||
       ((s->waiters.attributes&M1_IPC_TASK_PRIORITY) && t &&
        t->initial_priority<s->waiters.head->task->initial_priority)) {
        if(s->count>=count){s->count-=count;return 0;}
    }
    if(timeout==0)return M1_IPC_TIMEOUT;
    return block(s->waiters.context,&s->waiters,t,timeout,count,0,0);
}
static int rescan_semaphore(m1_semaphore *s)
{
    m1_wait_slot *w,*next;int status;
    for(w=s->waiters.head;w;w=next) {
        next=w->next;
        if(w->request>s->count){if(!(s->waiters.attributes&M1_SEM_BYPASS))break;continue;}
        s->count-=w->request;status=detach(w,0,1);if(status!=0)return status;
    }
    return 0;
}
int m1_sem_give_core(m1_semaphore *s,uint32_t count)
{
    if(!s || !queue_valid(&s->waiters,SEM))return M1_TASK_NO_TASK;
    if(!count || count>INT32_MAX)return M1_TASK_BAD_PARAMETER;
    if(count>s->maximum-s->count)return M1_IPC_OVERFLOW;
    s->count+=count;return rescan_semaphore(s);
}
static int flag_match(m1_event_flag *f,uint32_t request,uint32_t mode,uint32_t *out)
{
    if((mode&M1_FLAG_OR)?!(f->pattern&request):((f->pattern&request)!=request))return 0;
    *out=f->pattern;
    if(mode&M1_FLAG_BIT_CLEAR)f->pattern&=~request;
    if(mode&M1_FLAG_CLEAR)f->pattern=0;
    return 1;
}
int m1_flag_wait_core(m1_event_flag *f,m1_task *t,uint32_t bits,uint32_t mode,uint32_t *out,int32_t timeout)
{
    if(!f || !queue_valid(&f->waiters,FLAG))return M1_TASK_NO_TASK;
    if(!bits || (mode&~0x31u) || !out || timeout < -1)return M1_TASK_BAD_PARAMETER;
    if(!(f->waiters.attributes&M1_FLAG_MULTI) && f->waiters.head)return M1_IPC_MULTIWAIT;
    if(flag_match(f,bits,mode,out))return 0;
    if(!timeout)return M1_IPC_TIMEOUT;
    return block(f->waiters.context,&f->waiters,t,timeout,bits,mode,out);
}
int m1_flag_set_core(m1_event_flag *f,uint32_t bits)
{
    m1_wait_slot *w,*next;int status;
    if(!f || !queue_valid(&f->waiters,FLAG))return M1_TASK_NO_TASK;
    f->pattern|=bits;
    for(w=f->waiters.head;w;w=next) {
        next=w->next;
        if(flag_match(f,w->request,w->mode,w->output)){status=detach(w,0,1);if(status!=0)return status;}
    }
    return 0;
}
int m1_flag_clear_core(m1_event_flag *f,uint32_t retain_mask)
{
    if(!f || !queue_valid(&f->waiters,FLAG))return M1_TASK_NO_TASK;
    f->pattern&=retain_mask;return 0;
}
int m1_mail_send_core(m1_mailbox *m,m1_message *msg)
{
    m1_message *p=0,*n; m1_wait_slot *w;
    if(!m || !queue_valid(&m->waiters,MAIL))return M1_TASK_NO_TASK;
    if(!msg || msg->owner || ((m->waiters.attributes&M1_MAIL_PRIORITY) && msg->priority<=0))return M1_TASK_BAD_PARAMETER;
    w=m->waiters.head;
    if(w){msg->next=0;*(m1_message**)w->output=msg;return detach(w,0,1);}
    n=m->head;
    if(m->waiters.attributes&M1_MAIL_PRIORITY)while(n && n->priority<=msg->priority){p=n;n=n->next;}
    else{p=m->tail;n=0;}
    msg->owner=m;msg->next=n;
    if(p)p->next=msg;else m->head=msg;
    if(!n)m->tail=msg;
    return 0;
}
int m1_mail_receive_core(m1_mailbox *m,m1_task *t,m1_message **out,int32_t timeout)
{
    m1_message *msg;
    if(!m || !queue_valid(&m->waiters,MAIL))return M1_TASK_NO_TASK;
    if(!out || timeout < -1)return M1_TASK_BAD_PARAMETER;
    msg=m->head;
    if(msg){m->head=msg->next;if(!m->head)m->tail=0;msg->next=0;msg->owner=0;*out=msg;return 0;}
    if(!timeout)return M1_IPC_TIMEOUT;
    return block(m->waiters.context,&m->waiters,t,timeout,0,0,out);
}
int m1_wait_delete_core(m1_wait_queue *q)
{
    int status;
    if(!q || !q->alive || !context_valid(q->context))return M1_TASK_NO_TASK;
    q->alive=0; /* Deletion must not grant semaphore resources while draining. */
    while(q->head){status=detach(q->head,M1_IPC_DELETED,1);if(status!=0)return status;}
    if(q->type==MAIL) {
        m1_mailbox *m=(m1_mailbox*)q; m1_message *msg=m->head;
        while(msg){m1_message *next=msg->next;msg->owner=0;msg->next=0;msg=next;}
        m->head=m->tail=0;
    }
    q->alive=0;return 0;
}
int m1_delay_core(m1_ipc *c,m1_task *t,int32_t delay)
{return delay<0?M1_TASK_BAD_PARAMETER:block(c,0,t,delay,0,0,0);}
int m1_ipc_tick_core(m1_ipc *c)
{
    int status;if(!context_valid(c))return M1_TASK_BAD_CONTEXT;
    status=m1_timer_tick(&c->timers);if(status!=0)c->fault=status;
    return c->fault;
}
int m1_ipc_validate(const m1_ipc *c)
{
    size_t i;
    if(!context_valid(c) || m1_task_core_validate(c->kernel)!=0 || m1_timer_validate(&c->timers)!=0)return M1_TASK_CORRUPT;
    for(i=0;i<c->count;i++) {
        const m1_wait_slot *s=&c->slots[i];
        if(s->context!=c || s->task!=&c->kernel->tasks[i])return M1_TASK_CORRUPT;
        if(s->active) {
            const m1_wait_slot *p;size_t n=0;int found=0;
            if(s->task->state!=M1_TASK_WAIT || s->task->wait_cookie!=s || s->task->wait_resources!=1 || s->task->cancel_wait!=cancel_task)return M1_TASK_CORRUPT;
            if(s->queue) {
                if(!s->queue->alive || s->queue->context!=c)return M1_TASK_CORRUPT;
                for(p=s->queue->head;p;p=p->next) {
                    if(++n>c->count || !p->active || p->queue!=s->queue ||
                       (p->next && p->next->previous!=p))return M1_TASK_CORRUPT;
                    if(p==s)found=1;
                }
                if(!found || s->queue->head->previous || s->queue->tail->next)return M1_TASK_CORRUPT;
            }
        }else if(s->timeout.owner || s->queue || s->next || s->previous)return M1_TASK_CORRUPT;
    }
    return 0;
}

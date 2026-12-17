/* SPDX-License-Identifier: MIT */
#include "m1_timer.h"

static int before(uint64_t a,uint64_t b,uint64_t now)
{
    uint64_t da=a-now,db=b-now;
    if ((da>>63)!=(db>>63)) return (da>>63)!=0;
    return da<db;
}
void m1_timer_event_init(m1_timer_event *event)
{
    if (!event) return;
    event->next=event; event->previous=event; event->owner=0;
    event->deadline=0; event->callback=0; event->argument=0;
}
void m1_timer_init(m1_timer_queue *queue,uint64_t initial_now)
{
    if (!queue) return;
    queue->now=initial_now; queue->count=0; queue->processing=0;
    m1_timer_event_init(&queue->sentinel);
    queue->sentinel.owner=queue;
}
int m1_timer_validate(const m1_timer_queue *queue)
{
    const m1_timer_event *node,*previous;
    size_t seen=0;
    if (!queue) return M1_TIMER_BAD_PARAMETER;
    if (queue->count>M1_TIMER_LIMIT || queue->processing>1 ||
        queue->sentinel.owner!=queue || !queue->sentinel.next ||
        !queue->sentinel.previous) return M1_TIMER_CORRUPT;
    previous=&queue->sentinel; node=previous->next;
    while (node!=&queue->sentinel) {
        if (!node || seen>=queue->count || node->owner!=queue ||
            node->previous!=previous || !node->next ||
            (previous!=&queue->sentinel &&
             before(node->deadline,previous->deadline,queue->now)))
            return M1_TIMER_CORRUPT;
        previous=node; node=node->next; ++seen;
    }
    if (seen!=queue->count || queue->sentinel.previous!=previous)
        return M1_TIMER_CORRUPT;
    return M1_TIMER_OK;
}
static int inactive(const m1_timer_event *event)
{
    if (!event) return M1_TIMER_BAD_PARAMETER;
    if (event->owner) return M1_TIMER_BAD_STATE;
    return event->next==event && event->previous==event ?
           M1_TIMER_OK:M1_TIMER_CORRUPT;
}
int m1_timer_at(m1_timer_queue *queue,m1_timer_event *event,
                uint64_t deadline,m1_timer_callback callback,void *argument)
{
    m1_timer_event *following;
    int status=m1_timer_validate(queue);
    uint64_t distance;
    if (status) return status;
    status=inactive(event); if (status) return status;
    distance=deadline-queue->now;
    if ((distance>>63) || (queue->processing && distance==0))
        return M1_TIMER_BAD_PARAMETER;
    if (queue->count==M1_TIMER_LIMIT) return M1_TIMER_NO_SLOT;
    following=queue->sentinel.next;
    while (following!=&queue->sentinel &&
           !before(deadline,following->deadline,queue->now))
        following=following->next;
    event->deadline=deadline; event->callback=callback; event->argument=argument;
    event->owner=queue; event->next=following; event->previous=following->previous;
    following->previous->next=event; following->previous=event; ++queue->count;
    return M1_TIMER_OK;
}
int m1_timer_after(m1_timer_queue *queue,m1_timer_event *event,int32_t delay,
                   m1_timer_callback callback,void *argument)
{
    int status=m1_timer_validate(queue);
    if (status) return status;
    if (delay < -1) return M1_TIMER_BAD_PARAMETER;
    if (delay == -1) {
        status=inactive(event); if (status) return status;
        event->callback=callback; event->argument=argument; return M1_TIMER_OK;
    }
    return m1_timer_at(queue,event,queue->now+(uint32_t)delay+UINT64_C(1),
                       callback,argument);
}
int m1_timer_cancel(m1_timer_event *event)
{
    m1_timer_queue *queue;
    m1_timer_event *member;
    int status;
    if (!event) return M1_TIMER_BAD_PARAMETER;
    if (!event->owner) return inactive(event);
    queue=event->owner; status=m1_timer_validate(queue);
    if (status) return status;
    if (event==&queue->sentinel) return M1_TIMER_BAD_PARAMETER;
    member=queue->sentinel.next;
    while (member!=&queue->sentinel && member!=event) member=member->next;
    if (member!=event) return M1_TIMER_CORRUPT;
    event->previous->next=event->next; event->next->previous=event->previous;
    --queue->count; event->owner=0; event->next=event; event->previous=event;
    return M1_TIMER_OK;
}
int m1_timer_tick(m1_timer_queue *queue)
{
    size_t callbacks=0;
    uint64_t tick;
    int status=m1_timer_validate(queue);
    if (status) return status;
    if (queue->processing) return M1_TIMER_BAD_STATE;
    ++queue->now; tick=queue->now; queue->processing=1;
    while (queue->count) {
        m1_timer_event *event=queue->sentinel.next;
        uint64_t distance=event->deadline-tick;
        m1_timer_callback callback;
        void *argument;
        if (distance!=0 && !(distance>>63)) break;
        if (callbacks++==M1_TIMER_LIMIT) { status=M1_TIMER_CORRUPT; break; }
        callback=event->callback; argument=event->argument;
        status=m1_timer_cancel(event); if (status) break;
        if (callback) callback(argument);
        status=m1_timer_validate(queue);
        if (!status && queue->now!=tick) status=M1_TIMER_CORRUPT;
        if (status) break;
    }
    queue->processing=0;
    return status;
}

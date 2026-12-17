/* SPDX-License-Identifier: MIT */
#include "m1_timer.h"
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

enum { N=32 };
static unsigned log_ids[20000],log_count;
static void record(void *argument) { log_ids[log_count++]=(unsigned)(uintptr_t)argument; }
static uint32_t random_state=UINT32_C(0x6b258e93);
static uint32_t random_word(void)
{ random_state^=random_state<<13;random_state^=random_state>>17;
  random_state^=random_state<<5;return random_state; }
static m1_timer_queue special_queue;
static m1_timer_event periodic,neighbor;
static m1_timer_event capacity_events[M1_TIMER_LIMIT+1];
static unsigned periodic_count;
static void periodic_callback(void *argument)
{
    (void)argument; ++periodic_count;
    assert(periodic.owner==0);
    assert(m1_timer_tick(&special_queue)==M1_TIMER_BAD_STATE);
    assert(m1_timer_at(&special_queue,&periodic,special_queue.now,record,0)==M1_TIMER_BAD_PARAMETER);
    assert(m1_timer_cancel(&neighbor)==0);
    if (periodic_count<4) assert(m1_timer_after(&special_queue,&periodic,0,periodic_callback,0)==0);
}
int main(void)
{
    m1_timer_queue queue;
    m1_timer_event events[N],saved,fake;
    uint64_t deadlines[N],order[N],sequence=0,clock;
    unsigned active[N]={0},step,i,j,before_count;
    m1_timer_init(&queue,UINT64_MAX-10); clock=queue.now;
    for(i=0;i<N;++i) m1_timer_event_init(&events[i]);
    for(step=0;step<12000;++step) {
        unsigned id=random_word()%N,operation=random_word()%3;
        if(operation==0) {
            int32_t delay=(int32_t)(random_word()%16);
            int result=m1_timer_after(&queue,&events[id],delay,record,(void*)(uintptr_t)id);
            if(active[id]) assert(result==M1_TIMER_BAD_STATE);
            else {assert(result==0);active[id]=1;deadlines[id]=clock+(unsigned)delay+1;order[id]=sequence++;}
        } else if(operation==1) {
            assert(m1_timer_cancel(&events[id])==0);active[id]=0;
        } else {
            unsigned expected[N],count=0;
            ++clock;
            for(i=0;i<N;++i) if(active[i] && (deadlines[i]==clock || (deadlines[i]-clock)>>63)) expected[count++]=i;
            for(i=1;i<count;++i) {
                unsigned value=expected[i];j=i;
                while(j && ((deadlines[value]-clock)<(deadlines[expected[j-1]]-clock) ||
                      (deadlines[value]==deadlines[expected[j-1]] && order[value]<order[expected[j-1]])))
                    {expected[j]=expected[j-1];--j;}
                expected[j]=value;
            }
            before_count=log_count;assert(m1_timer_tick(&queue)==0);
            assert(log_count-before_count==count);
            for(i=0;i<count;++i){assert(log_ids[before_count+i]==expected[i]);active[expected[i]]=0;}
        }
        assert(queue.now==clock && m1_timer_validate(&queue)==0);
        for(i=0,j=0;i<N;++i){assert((events[i].owner!=0)==(active[i]!=0));j+=active[i];}
        assert(queue.count==j);
    }
    for(i=0;i<N;++i) assert(m1_timer_cancel(&events[i])==0);
    saved=events[0]; assert(m1_timer_after(&queue,&events[0],-2,record,0)==M1_TIMER_BAD_PARAMETER);
    assert(memcmp(&saved,&events[0],sizeof(saved))==0);
    assert(m1_timer_after(&queue,&events[0],-1,record,(void*)1)==0 && !events[0].owner);
    assert(m1_timer_at(&queue,&events[0],queue.now+(UINT64_C(1)<<63),0,0)==M1_TIMER_BAD_PARAMETER);
    assert(m1_timer_at(&queue,&events[0],queue.now-1,0,0)==M1_TIMER_BAD_PARAMETER);
    assert(m1_timer_at(&queue,&events[0],queue.now+INT64_MAX,0,0)==0);
    assert(m1_timer_cancel(&events[0])==0);
    assert(m1_timer_after(&queue,&events[0],INT32_MAX,0,0)==0);
    assert(events[0].deadline==queue.now+UINT64_C(2147483648));
    assert(m1_timer_cancel(&events[0])==0);
    m1_timer_event_init(&fake);fake.owner=&queue;
    assert(m1_timer_cancel(&fake)==M1_TIMER_CORRUPT && queue.count==0);
    assert(m1_timer_cancel(&queue.sentinel)==M1_TIMER_BAD_PARAMETER);
    queue.count=1;assert(m1_timer_validate(&queue)==M1_TIMER_CORRUPT);queue.count=0;
    m1_timer_init(&special_queue,UINT64_MAX-1);
    m1_timer_event_init(&periodic);m1_timer_event_init(&neighbor);
    assert(m1_timer_after(&special_queue,&periodic,0,periodic_callback,0)==0);
    assert(m1_timer_after(&special_queue,&neighbor,0,record,0)==0);
    for(i=0;i<4;++i) assert(m1_timer_tick(&special_queue)==0);
    assert(periodic_count==4 && special_queue.now==2 && special_queue.count==0);
    m1_timer_init(&queue,0);
    for(i=0;i<=M1_TIMER_LIMIT;++i) m1_timer_event_init(&capacity_events[i]);
    for(i=0;i<M1_TIMER_LIMIT;++i)
        assert(m1_timer_after(&queue,&capacity_events[i],0,0,0)==0);
    assert(m1_timer_after(&queue,&capacity_events[M1_TIMER_LIMIT],0,0,0)==M1_TIMER_NO_SLOT);
    assert(queue.count==M1_TIMER_LIMIT && !capacity_events[M1_TIMER_LIMIT].owner);
    assert(m1_timer_tick(&queue)==0 && queue.count==0);
    puts("{\"status\":\"passed\",\"random_operations\":12000,\"callbacks\":\"FIFO oracle\",\"wrap64\":true,\"periodic_rearm_and_neighbor_cancel\":true}");
    return 0;
}

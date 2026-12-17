/* SPDX-License-Identifier: MIT
 * Independent state/priority/FIFO oracle, not ARM execution or vendor ABI.
 */
#include "m1_task.h"
#include <assert.h>
#include <stdalign.h>
#include <stdio.h>
#include <string.h>
#define N 16
static alignas(8) unsigned char arena[131072],external[4096];
static m1_task pool[N];static m1_task_kernel kernel;static m1_heap heap;
static unsigned states[N],priorities[N],arguments[N],generations[N];
static unsigned free_ids[N],free_n;static unsigned long order[N],clock_value;
static unsigned random_state=0x6171a573,checks;
static unsigned rnd(void){random_state^=random_state<<13;random_state^=random_state>>17;random_state^=random_state<<5;return random_state;}
static int next_model(void){int best=-1;unsigned i;for(i=0;i<N;i++)if(states[i]==1 && (best<0||priorities[i]<priorities[best]||(priorities[i]==priorities[best]&&order[i]<order[best])))best=(int)i;return best;}
static void add_free(unsigned id){free_ids[free_n++]=id;}
static unsigned pop_free(void){unsigned id=free_ids[0];memmove(free_ids,free_ids+1,(--free_n)*sizeof(*free_ids));return id;}
static void reset(void){unsigned i;assert(m1_heap_init(&heap,arena,sizeof arena)==0);assert(m1_task_core_init(&kernel,pool,N,&heap,0x10000fc0)==0);free_n=0;clock_value=0;for(i=0;i<N;i++){states[i]=priorities[i]=arguments[i]=generations[i]=0;add_free(i);}}
static void verify(void){
 unsigned i,ready=0,allocated=0;int next=next_model();m1_heap_stats stats;
 assert(m1_task_core_validate(&kernel)==0);assert(m1_task_core_next(&kernel)==(next<0?0:&pool[next]));
 for(i=0;i<N;i++){
  m1_task*t=&pool[i];assert(t->state==states[i] && t->generation==generations[i]);
  if(states[i]==1)++ready;
  if(states[i]!=0){
   m1_arm_task_frame*f=(void *)((unsigned char*)t->stack_base+t->stack_bytes-76);unsigned k;
   ++allocated;assert(t->owns_stack && t->ready.priority==priorities[i]);
   assert(t->switch_state.saved_frame==(uint32_t)(uintptr_t)f);
   assert(f->r[0]==arguments[i] && f->r[1]==0x12340000+i);
   for(k=2;k<12;k++)assert(f->r[k]==0);
   assert(f->context_mode==0 && f->user_sp==(uint32_t)((uintptr_t)t->stack_base+t->stack_bytes));
   assert(f->user_lr==0x10000fc0 && f->svc_lr==0x10000fc0 && f->restore_r12==0);
   assert(f->cpsr==0x13 && f->pc==0x20001000+i*4);
  }
 }
 assert(kernel.ready.count==ready);assert(m1_heap_get_stats(&heap,&stats)==0 && stats.allocated_blocks==allocated);++checks;
}
static void random_model(void){
 unsigned step;reset();
 for(step=0;step<12000;step++){
  unsigned op=rnd()%6,id=rnd()%N,arg=rnd();int current=next_model(),result,expected;m1_task*cur=current<0?0:&pool[current];
  if(op==0){
   m1_task_spec spec={0,0x20001000,0,1+rnd()%4,512,0};unsigned slot=free_n?free_ids[0]:0;
   spec.entry+=slot*4;spec.exinf=0x12340000+slot;
   result=m1_task_core_create(&kernel,&spec);
   if(!free_n)assert(result==M1_TASK_NO_SLOT);
   else{assert(result==(int)slot+1);assert(pop_free()==slot);states[slot]=8;priorities[slot]=spec.priority-1;arguments[slot]=0;++generations[slot];}
  }else if(op==1){
   result=m1_task_core_start(&kernel,id+1,arg,cur);expected=id==(unsigned)current?M1_TASK_BAD_STATE:states[id]==0?M1_TASK_NO_TASK:states[id]!=8?M1_TASK_BAD_STATE:0;
   assert(result==expected);if(result==0){states[id]=1;arguments[id]=arg;order[id]=++clock_value;}
  }else if(op==2){
   result=m1_task_core_delete(&kernel,id+1,cur);expected=id==(unsigned)current?M1_TASK_BAD_STATE:states[id]==0?M1_TASK_NO_TASK:states[id]!=8?M1_TASK_BAD_STATE:0;
   assert(result==expected);if(result==0){states[id]=0;add_free(id);}
  }else if(op==3){
   result=m1_task_core_terminate(&kernel,id+1,cur);expected=id==(unsigned)current?M1_TASK_BAD_STATE:states[id]==0?M1_TASK_NO_TASK:states[id]!=1?M1_TASK_BAD_STATE:0;
   assert(result==expected);if(result==0){states[id]=8;arguments[id]=0;}
  }else if(op==4){
   result=m1_task_core_rotate(&kernel,cur);assert(result==(cur?0:M1_TASK_BAD_CONTEXT));if(cur)order[current]=++clock_value;
  }else if(cur){
   int remove=(int)(rnd()&1);assert(m1_task_core_begin_retire(&kernel,cur)==0);states[current]=128;
   assert(m1_task_core_validate(&kernel)==0 && cur->stack_base!=0);
   assert(m1_task_core_start(&kernel,cur->id,arg,0)==M1_TASK_BAD_STATE);
   assert(m1_task_core_delete(&kernel,cur->id,0)==M1_TASK_BAD_STATE);
   assert(m1_task_core_finish_retire(&kernel,cur,remove)==0);
   states[current]=remove?0:8;arguments[current]=0;if(remove)add_free((unsigned)current);
  }
  verify();
 }
 printf("\"random_task_model\":{\"steps\":12000,\"invariant_checks\":%u}",checks);
}
static void edge_cases(void){
 m1_task_spec s={0,0x20002000,0x11111111,1,512,0};int id;void*external_heap;size_t before;
 m1_heap_stats stats;reset();s.attributes=M1_TASK_USER_STACK;s.stack_buffer=external;
 id=m1_task_core_create(&kernel,&s);assert(id==1 && !pool[0].owns_stack);
 s.exinf=0x22222222;assert(m1_task_core_create(&kernel,&s)==M1_TASK_BAD_PARAMETER);
 assert(((m1_arm_task_frame*)(external+512-76))->r[1]==0x11111111);
 assert(m1_task_core_delete(&kernel,1,0)==0);assert(m1_heap_get_stats(&heap,&stats)==0 && stats.allocated_blocks==0);
 external_heap=m1_heap_alloc(&heap,512);assert(external_heap && m1_heap_allocation_size(&heap,external_heap)==512);
 assert(m1_heap_allocation_size(&heap,(char*)external_heap+8)==0);
 s.stack_buffer=external_heap;id=m1_task_core_create(&kernel,&s);assert(id==2);
 assert(m1_task_core_delete(&kernel,(unsigned)id,0)==0);
 assert(m1_heap_allocation_size(&heap,external_heap)==512);assert(m1_heap_free(&heap,external_heap)==0);
 s.stack_buffer=(void*)(heap.arena_address+4*sizeof(size_t));assert(m1_task_core_create(&kernel,&s)==M1_TASK_BAD_PARAMETER);
 s.attributes=0;s.stack_buffer=0;kernel.free_head=N;assert(m1_heap_get_stats(&heap,&stats)==0);before=stats.allocated_blocks;
 assert(m1_task_core_create(&kernel,&s)==M1_TASK_CORRUPT);assert(m1_heap_get_stats(&heap,&stats)==0 && stats.allocated_blocks==before);
 reset();pool[0].free_next=N;assert(m1_task_core_create(&kernel,&s)==M1_TASK_CORRUPT);
 assert(m1_heap_get_stats(&heap,&stats)==0 && stats.allocated_blocks==0);
 reset();id=m1_task_core_create(&kernel,&s);assert(id==1);kernel.free_tail=0;
 assert(m1_task_core_delete(&kernel,1,0)==M1_TASK_CORRUPT);
 assert(pool[0].state==M1_TASK_DORMANT && m1_heap_allocation_size(&heap,pool[0].stack_base)==512);
 reset();id=m1_task_core_create(&kernel,&s);assert(id==1);pool[0].state=3;assert(m1_task_core_validate(&kernel)==M1_TASK_CORRUPT);
 pool[0].state=M1_TASK_WAIT;pool[0].wait_resources=1;
 assert(m1_task_core_terminate(&kernel,1,0)==M1_TASK_UNSUPPORTED && pool[0].state==M1_TASK_WAIT && pool[0].wait_resources==1);
 pool[0].state=M1_TASK_DORMANT;pool[0].wait_resources=0;pool[0].held_mutexes=1;
 assert(m1_task_core_delete(&kernel,1,0)==M1_TASK_UNSUPPORTED);
 pool[0].held_mutexes=0;assert(m1_task_core_delete(&kernel,1,0)==0);
 s.stack_bytes=(size_t)INT32_MAX;assert(m1_task_core_create(&kernel,&s)==M1_TASK_BAD_PARAMETER);
 s.stack_bytes=512;s.entry=0;assert(m1_task_core_create(&kernel,&s)==M1_TASK_BAD_PARAMETER);
 printf(",\"edges\":{\"external_nonoverlap\":true,\"external_heap_ownership\":true,\"invalid_state\":true,\"corrupt_free_queue_nonallocation\":true,\"unsupported_cleanup_rejected\":true}");
}
int main(void){printf("{");random_model();edge_cases();puts("}");return 0;}

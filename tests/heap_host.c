/* Independent deterministic host allocator checks; not vendor/hardware proof. */
#include "m1_heap.h"
#include <assert.h>
#include <stdalign.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define ARENA 8192
#define SLOTS 64
static uint32_t random_state=0x51a17b23;
static uint32_t rnd(void) {random_state^=random_state<<13;random_state^=random_state>>17;random_state^=random_state<<5;return random_state;}
static void random_sequence(void) {
 alignas(8) unsigned char arena[ARENA],other[64];m1_heap heap;void *p[SLOTS]={0};size_t lengths[SLOTS]={0};unsigned char tags[SLOTS]={0};unsigned step,i,j;size_t allocations=0,releases=0;
 assert(m1_heap_init(&heap,arena,sizeof arena)==0);
 for(step=0;step<30000;step++) {
  for(i=0;i<SLOTS;i++)if(p[i])for(j=0;j<lengths[i];j++)assert(((unsigned char *)p[i])[j]==tags[i]);
  i=rnd()%SLOTS;
  if(p[i]) { assert(m1_heap_free(&heap,p[i])==0);p[i]=0;++releases; }
  else {lengths[i]=1+rnd()%350;p[i]=m1_heap_alloc(&heap,lengths[i]);if(p[i]){assert(((uintptr_t)p[i]&7)==0);tags[i]=(unsigned char)(rnd()|1);memset(p[i],tags[i],lengths[i]);++allocations;}}
  assert(m1_heap_validate(&heap)==0);
  if(step%97==0) {
   unsigned char copy[ARENA];m1_heap state=heap;memcpy(copy,arena,sizeof copy);
   assert(m1_heap_free(&heap,other)==M1_HEAP_INVALID_POINTER);
   assert(m1_heap_free(&heap,0)==0);
   if(p[i])assert(m1_heap_free(&heap,(unsigned char *)p[i]+1)==M1_HEAP_INVALID_POINTER);
   assert(memcmp(copy,arena,sizeof copy)==0 && memcmp(&state,&heap,sizeof heap)==0);
  }
 }
 for(i=0;i<SLOTS;i++)if(p[i])assert(m1_heap_free(&heap,p[i])==0);
 m1_heap_stats stats;assert(m1_heap_get_stats(&heap,&stats)==0);
 assert(stats.allocated_blocks==0 && stats.free_blocks==1 && stats.total_free_bytes==stats.capacity_bytes);
 printf("\"random_sequence\":{\"steps\":30000,\"allocations\":%zu,\"releases_during_sequence\":%zu,\"all_payloads_preserved\":true,\"coalesced_to_one_block\":true}",allocations,releases);
}
static void corruption(void) {
 alignas(8) unsigned char arena[1024];unsigned char pristine[1024];m1_heap heap;void *p[3];size_t i,j,tested=0;
 assert(m1_heap_init(&heap,arena,sizeof arena)==0);
 p[0]=m1_heap_alloc(&heap,64);p[1]=m1_heap_alloc(&heap,128);p[2]=m1_heap_alloc(&heap,32);assert(p[0]&&p[1]&&p[2]);memcpy(pristine,arena,sizeof arena);
 for(i=0;i<3;i++)for(j=0;j<4*sizeof(size_t);j++) {
  unsigned char *header=(unsigned char *)p[i]-4*sizeof(size_t);memcpy(arena,pristine,sizeof arena);header[j]^=1;
  unsigned char broken[1024];memcpy(broken,arena,sizeof arena);m1_heap_stats stats,sentinel;memset(&stats,0xA5,sizeof stats);sentinel=stats;
  assert(m1_heap_validate(&heap)==M1_HEAP_CORRUPT);assert(m1_heap_alloc(&heap,8)==0);assert(m1_heap_free(&heap,p[i])==M1_HEAP_CORRUPT);assert(m1_heap_get_stats(&heap,&stats)==M1_HEAP_CORRUPT);
  assert(memcmp(broken,arena,sizeof arena)==0 && memcmp(&stats,&sentinel,sizeof stats)==0);++tested;
 }
 memcpy(arena,pristine,sizeof arena);assert(m1_heap_validate(&heap)==0);
 assert(m1_heap_free(&heap,p[1])==0);assert(m1_heap_free(&heap,p[1])==M1_HEAP_DOUBLE_FREE);assert(m1_heap_free(&heap,p[0])==0);assert(m1_heap_free(&heap,p[1])==M1_HEAP_INVALID_POINTER);assert(m1_heap_free(&heap,p[2])==0);
 printf(",\"metadata_corruption\":{\"single_byte_cases\":%zu,\"corruption_detected\":true,\"failure_does_not_mutate\":true,\"double_free_and_coalesced_boundary_checked\":true}",tested);
}
static void limits_and_aba(void) {
 alignas(8) unsigned char arena[512];m1_heap heap;assert(m1_heap_init(&heap,arena+1,sizeof arena-1)==0);unsigned char copy[512];memcpy(copy,arena,sizeof arena);
 assert(m1_heap_alloc(&heap,0)==0 && m1_heap_alloc(&heap,SIZE_MAX)==0 && m1_heap_alloc(&heap,SIZE_MAX-7)==0 && m1_heap_alloc(&heap,512)==0);assert(memcmp(copy,arena,sizeof arena)==0);
 void *a=m1_heap_alloc(&heap,64);assert(a && m1_heap_free(&heap,a)==0);void *b=m1_heap_alloc(&heap,64);assert(a==b);assert(m1_heap_free(&heap,a)==0);
 printf(",\"limits_and_ABA\":{\"overflow_and_exhaustion_nonmutation\":true,\"stale_alias_can_free_reused_address\":true,\"ABA_explicitly_documented_limitation\":true}");
}
int main(void) {printf("{");random_sequence();corruption();limits_and_aba();puts("}");return 0;}

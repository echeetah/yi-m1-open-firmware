/* SPDX-License-Identifier: MIT */
#include "m1_ready_queue.h"

static m1_ready_node *node_from_link(m1_ready_link *link)
{
    return (m1_ready_node *)((char *)link - offsetof(m1_ready_node, link));
}

static void bitmap_set(m1_ready_queue *queue, unsigned priority)
{
    queue->bitmap[priority / 8u] |= (uint8_t)(1u << (priority % 8u));
}

static void bitmap_clear(m1_ready_queue *queue, unsigned priority)
{
    queue->bitmap[priority / 8u] &= (uint8_t)~(1u << (priority % 8u));
}

void m1_ready_queue_init(m1_ready_queue *queue)
{
    unsigned priority;
    if (queue == NULL) {
        return;
    }
    for (priority = 0; priority < M1_READY_PRIORITY_COUNT; ++priority) {
        queue->heads[priority].next = &queue->heads[priority];
        queue->heads[priority].previous = &queue->heads[priority];
    }
    for (priority = 0; priority < M1_READY_BITMAP_BYTES; ++priority) {
        queue->bitmap[priority] = 0;
    }
    queue->count = 0;
}

m1_ready_result m1_ready_node_init(m1_ready_node *node, unsigned priority)
{
    if (node == NULL || priority >= M1_READY_PRIORITY_COUNT) {
        return M1_READY_BAD_ARGUMENT;
    }
    node->link.next = NULL;
    node->link.previous = NULL;
    node->owner = NULL;
    node->priority = (uint8_t)priority;
    return M1_READY_OK;
}

m1_ready_result m1_ready_push(m1_ready_queue *queue, m1_ready_node *node)
{
    m1_ready_link *head;
    m1_ready_link *tail;
    if (queue == NULL || node == NULL || node->priority >= M1_READY_PRIORITY_COUNT) {
        return M1_READY_BAD_ARGUMENT;
    }
    if (node->owner != NULL) {
        return M1_READY_ALREADY_QUEUED;
    }
    if (node->link.next != NULL || node->link.previous != NULL) {
        return M1_READY_CORRUPT;
    }
    if (queue->count == SIZE_MAX) {
        return M1_READY_OVERFLOW;
    }
    head = &queue->heads[node->priority];
    tail = head->previous;
    if (head->next == NULL || tail == NULL || tail->next != head ||
        head->next->previous != head) {
        return M1_READY_CORRUPT;
    }
    /* Observed 0x39c8..0x39e4: append behind current tail, retaining head. */
    node->link.next = head;
    node->link.previous = tail;
    tail->next = &node->link;
    head->previous = &node->link;
    node->owner = queue;
    ++queue->count;
    bitmap_set(queue, node->priority);
    return M1_READY_OK;
}

m1_ready_result m1_ready_remove(m1_ready_queue *queue, m1_ready_node *node)
{
    m1_ready_link *head;
    if (queue == NULL || node == NULL) {
        return M1_READY_BAD_ARGUMENT;
    }
    if (node->owner == NULL) {
        return M1_READY_NOT_QUEUED;
    }
    if (node->owner != queue) {
        return M1_READY_WRONG_QUEUE;
    }
    if (node->priority >= M1_READY_PRIORITY_COUNT || queue->count == 0 ||
        node->link.next == NULL || node->link.previous == NULL ||
        node->link.next->previous != &node->link ||
        node->link.previous->next != &node->link) {
        return M1_READY_CORRUPT;
    }
    head = &queue->heads[node->priority];
    node->link.previous->next = node->link.next;
    node->link.next->previous = node->link.previous;
    --queue->count;
    if (head->next == head) {
        bitmap_clear(queue, node->priority);
    }
    node->owner = NULL;
    node->link.next = NULL;
    node->link.previous = NULL;
    return M1_READY_OK;
}

uint32_t m1_ready_bitmap(const m1_ready_queue *queue)
{
    if (queue == NULL) {
        return 0;
    }
    return (uint32_t)queue->bitmap[0] |
           ((uint32_t)queue->bitmap[1] << 8) |
           ((uint32_t)queue->bitmap[2] << 16) |
           ((uint32_t)queue->bitmap[3] << 24);
}

unsigned m1_ready_highest_priority(const m1_ready_queue *queue)
{
    unsigned priority;
    if (queue != NULL) {
        for (priority = 0; priority < M1_READY_PRIORITY_COUNT; ++priority) {
            if ((queue->bitmap[priority / 8u] & (1u << (priority % 8u))) != 0) {
                return priority;
            }
        }
    }
    return M1_READY_PRIORITY_COUNT;
}

m1_ready_node *m1_ready_peek(const m1_ready_queue *queue)
{
    unsigned priority = m1_ready_highest_priority(queue);
    if (priority == M1_READY_PRIORITY_COUNT || queue->heads[priority].next == NULL ||
        queue->heads[priority].next == &queue->heads[priority]) {
        return NULL;
    }
    return node_from_link(queue->heads[priority].next);
}

m1_ready_result m1_ready_pop(m1_ready_queue *queue, m1_ready_node **node)
{
    m1_ready_node *candidate;
    m1_ready_result result;
    if (queue == NULL || node == NULL) {
        return M1_READY_BAD_ARGUMENT;
    }
    *node = NULL;
    candidate = m1_ready_peek(queue);
    if (candidate == NULL) {
        return m1_ready_bitmap(queue) == 0 ? M1_READY_EMPTY : M1_READY_CORRUPT;
    }
    result = m1_ready_remove(queue, candidate);
    if (result == M1_READY_OK) {
        *node = candidate;
    }
    return result;
}

m1_ready_result m1_ready_validate(const m1_ready_queue *queue)
{
    unsigned priority;
    size_t visited = 0;
    uint32_t expected_bitmap = 0;
    if (queue == NULL) {
        return M1_READY_BAD_ARGUMENT;
    }
    for (priority = 0; priority < M1_READY_PRIORITY_COUNT; ++priority) {
        const m1_ready_link *head = &queue->heads[priority];
        m1_ready_link *link = head->next;
        if (link == NULL || head->previous == NULL) {
            return M1_READY_CORRUPT;
        }
        if (link != head) {
            expected_bitmap |= UINT32_C(1) << priority;
        }
        while (link != head) {
            m1_ready_node *node;
            if (visited >= queue->count || link == NULL || link->next == NULL ||
                link->previous == NULL || link->next->previous != link ||
                link->previous->next != link) {
                return M1_READY_CORRUPT;
            }
            node = node_from_link(link);
            if (node->owner != queue || node->priority != priority) {
                return M1_READY_CORRUPT;
            }
            ++visited;
            link = link->next;
        }
        if (head->previous->next != head || head->next->previous != head) {
            return M1_READY_CORRUPT;
        }
    }
    return visited == queue->count && expected_bitmap == m1_ready_bitmap(queue)
         ? M1_READY_OK : M1_READY_CORRUPT;
}

#ifndef GHIDRA_IOS_CORE_BRIDGE_H
#define GHIDRA_IOS_CORE_BRIDGE_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
// Returns a heap-allocated UTF-8 JSON object, or NULL on allocation failure.
char *gi_analyze(const uint8_t *data, size_t size);
void gi_free(char *pointer);
#ifdef __cplusplus
}
#endif
#endif

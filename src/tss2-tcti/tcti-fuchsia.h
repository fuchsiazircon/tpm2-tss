#ifndef TCTI_FUCHSIA_H
#define TCTI_FUCHSIA_H

#include "tcti-common.h"
#include "util/io.h"

/**
 * An arbitrary random value that defines this TCTI implementation is
 * the Fuchsia implementation. The only requirement is that this value
 * is unique.
 */
#define TCTI_FUCHSIA_MAGIC 0x1edac3f17ace50d7ULL

typedef struct {
    TSS2_TCTI_COMMON_CONTEXT common;
    void* internal;
} TSS2_TCTI_FUCHSIA_CONTEXT;


#endif /* TCTI_FUCHSIA_H */

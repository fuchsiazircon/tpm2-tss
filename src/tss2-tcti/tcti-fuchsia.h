#ifndef TCTI_FUCHSIA_H
#define TCTI_FUCHSIA_H

#include "tcti-common.h"
#include "util/io.h"

#define TCTI_FUCHSIA_MAGIC 0x777ULL

typedef struct {
    TSS2_TCTI_COMMON_CONTEXT common;
    void* internal;
} TSS2_TCTI_FUCHSIA_CONTEXT;


#endif /* TCTI_FUCHSIA_H */

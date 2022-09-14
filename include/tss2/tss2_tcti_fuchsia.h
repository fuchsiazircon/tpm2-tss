#ifndef TSS2_TCTI_FUCHSIA_H
#define TSS2_TCTI_FUCHSIA_H

#include "tss2_tcti.h"

#ifdef __cplusplus
extern "C" {
#endif

TSS2_RC Tss2_Tcti_Fuchsia_Init(TSS2_TCTI_CONTEXT *tctiContext, size_t *size, const char *conf);

#ifdef __cplusplus
}
#endif

#endif /* TSS2_TCTI_FUCHSIA_H */

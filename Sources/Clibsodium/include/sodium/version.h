
#ifndef sodium_version_H
#define sodium_version_H

#include "export.h"

/* Vendor: libsodium 1.0.22-RELEASE (jedisct1/libsodium, commit 77e1ce5d6dee871c49ef211222ba18ef0c486bda).
 * Gerado à mão a partir de include/sodium/version.h.in (substitui o passo do ./configure).
 * Modo FULL (SODIUM_LIBRARY_MINIMAL NÃO definido). */

#define SODIUM_VERSION_STRING "1.0.22"

#define SODIUM_LIBRARY_VERSION_MAJOR 26
#define SODIUM_LIBRARY_VERSION_MINOR 4

#ifdef __cplusplus
extern "C" {
#endif

SODIUM_EXPORT
const char *sodium_version_string(void);

SODIUM_EXPORT
int         sodium_library_version_major(void);

SODIUM_EXPORT
int         sodium_library_version_minor(void);

SODIUM_EXPORT
int         sodium_library_minimal(void);

#ifdef __cplusplus
}
#endif

#endif

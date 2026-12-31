/* Mirror the Rust const checks in lib.rs using the target compiler and headers. */
#include <stddef.h>
#include "miniupnpc.h"

#ifdef _MSC_VER
#define ALIGNMENT(type) __alignof(type)
#else
#define ALIGNMENT(type) __alignof__(type)
#endif

#define PTR_BYTES sizeof(void *)
#define LAYOUT(type, bytes, alignment) \
    typedef char check_##type[(sizeof(struct type) == (bytes) && \
        ALIGNMENT(struct type) == (alignment)) ? 1 : -1]
#define FIELD(type, name, offset, bytes) \
    typedef char check_##type##_##name[(offsetof(struct type, name) == (offset) && \
        sizeof(((struct type *)0)->name) == (bytes)) ? 1 : -1]

/* C owns the variable-length tail. Only the prefix crosses the boundary. */
typedef char check_UPNPDev_alignment[ALIGNMENT(struct UPNPDev) == PTR_BYTES ? 1 : -1];
FIELD(UPNPDev, pNext, 0, PTR_BYTES);
FIELD(UPNPDev, descURL, PTR_BYTES, PTR_BYTES);
FIELD(UPNPDev, st, 2 * PTR_BYTES, PTR_BYTES);
FIELD(UPNPDev, usn, 3 * PTR_BYTES, PTR_BYTES);
FIELD(UPNPDev, scope_id, 4 * PTR_BYTES, 4);

LAYOUT(UPNPUrls, 5 * PTR_BYTES, PTR_BYTES);
FIELD(UPNPUrls, controlURL, 0, PTR_BYTES);
FIELD(UPNPUrls, ipcondescURL, PTR_BYTES, PTR_BYTES);
FIELD(UPNPUrls, controlURL_CIF, 2 * PTR_BYTES, PTR_BYTES);
FIELD(UPNPUrls, controlURL_6FC, 3 * PTR_BYTES, PTR_BYTES);
FIELD(UPNPUrls, rootdescURL, 4 * PTR_BYTES, PTR_BYTES);

LAYOUT(IGDdatas_service, 512, 1);
FIELD(IGDdatas_service, controlurl, 0, 128);
FIELD(IGDdatas_service, eventsuburl, 128, 128);
FIELD(IGDdatas_service, scpdurl, 256, 128);
FIELD(IGDdatas_service, servicetype, 384, 128);

LAYOUT(IGDdatas, 2948, 4);
FIELD(IGDdatas, cureltname, 0, 128);
FIELD(IGDdatas, urlbase, 128, 128);
FIELD(IGDdatas, presentationurl, 256, 128);
FIELD(IGDdatas, level, 384, 4);
FIELD(IGDdatas, CIF, 388, 512);
FIELD(IGDdatas, first, 900, 512);
FIELD(IGDdatas, second, 1412, 512);
FIELD(IGDdatas, IPv6FC, 1924, 512);
FIELD(IGDdatas, tmp, 2436, 512);

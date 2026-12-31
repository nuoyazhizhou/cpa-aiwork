#include "native.h"
#include "_cgo_export.h"

static int aiwork_call(const char *method, const uint8_t *request,
                       size_t request_len, cliproxy_buffer *response) {
    return aiworkPluginCall((char *)method, (uint8_t *)request, request_len, response);
}

void aiwork_set_api(cliproxy_plugin_api *api) {
    api->call = aiwork_call;
    api->free_buffer = aiworkPluginFree;
    api->shutdown = aiworkPluginShutdown;
}

int aiwork_host_call(const cliproxy_host_api *host, const char *method,
                     const uint8_t *request, size_t request_len, cliproxy_buffer *response) {
    return host->call(host->host_ctx, method, request, request_len, response);
}

void aiwork_host_free(const cliproxy_host_api *host, void *ptr, size_t len) {
    host->free_buffer(ptr, len);
}
